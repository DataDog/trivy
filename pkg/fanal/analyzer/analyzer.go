package analyzer

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
	"golang.org/x/xerrors"

	fos "github.com/aquasecurity/trivy/pkg/fanal/analyzer/os"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/licensing"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/mapfs"
	"github.com/aquasecurity/trivy/pkg/misconf"
	"github.com/aquasecurity/trivy/pkg/parallel"
	"github.com/aquasecurity/trivy/pkg/types"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
	xslices "github.com/aquasecurity/trivy/pkg/x/slices"
)

var (
	analyzers     = make(map[Type]analyzer)
	postAnalyzers = make(map[Type]postAnalyzerInitialize)

	// ErrUnknownOS occurs when unknown OS is analyzed.
	ErrUnknownOS = xerrors.New("unknown OS")
	// ErrPkgAnalysis occurs when the analysis of packages is failed.
	ErrPkgAnalysis = xerrors.New("failed to analyze packages")
	// ErrNoPkgsDetected occurs when the required files for an OS package manager are not detected
	ErrNoPkgsDetected = xerrors.New("no packages detected")
)

//////////////////////
// Analyzer options //
//////////////////////

// AnalyzerOptions is used to initialize analyzers
type AnalyzerOptions struct {
	Group                Group
	Parallel             int
	FilePatterns         []string
	DisabledAnalyzers    []Type
	DetectionPriority    ftypes.DetectionPriority
	MisconfScannerOption misconf.ScannerOption
	SecretScannerOption  SecretScannerOption
	LicenseScannerOption LicenseScannerOption

	// DeferApplicationAnalyzers runs the per-file application analyzers
	// (TypeDeferred) after the walk and PostAnalyze, on the files no OS
	// package owns. Set it only for an artifact whose files stay on disk, so
	// that deferring a file costs a link: an image layer or a VM disk would
	// copy each one aside. Unset, they run during the walk, as upstream does.
	DeferApplicationAnalyzers bool

	// PackageFiles lists the installed files of third-party dpkg and rpm
	// packages and of Python wheels, which name the package that owns a file
	// whose usage is recorded. Unset, dpkg and rpm list the files of official
	// packages alone, as upstream does.
	PackageFiles bool
}

type SecretScannerOption struct {
	ConfigPath string
}

type LicenseScannerOption struct {
	// Use license classifier to get better results though the classification is expensive.
	Full                      bool
	ClassifierConfidenceLevel float64
}

////////////////
// Interfaces //
////////////////

// Initializer represents analyzers that need to take parameters from users
type Initializer interface {
	Init(AnalyzerOptions) error
}

type analyzer interface {
	Type() Type
	Version() int
	Analyze(ctx context.Context, input AnalysisInput) (*AnalysisResult, error)
	Required(filePath string, info os.FileInfo) bool
}

type PostAnalyzer interface {
	Type() Type
	Version() int
	PostAnalyze(ctx context.Context, input PostAnalysisInput) (*AnalysisResult, error)
	Required(filePath string, info os.FileInfo) bool
}

////////////////////
// Analyzer group //
////////////////////

type Group string

const GroupBuiltin Group = "builtin"

func RegisterAnalyzer(analyzer analyzer) {
	if _, ok := analyzers[analyzer.Type()]; ok {
		log.Fatal("Analyzer is registered twice", log.String("type", string(analyzer.Type())))
	}
	analyzers[analyzer.Type()] = analyzer
}

type postAnalyzerInitialize func(options AnalyzerOptions) (PostAnalyzer, error)

func RegisterPostAnalyzer(t Type, initializer postAnalyzerInitialize) {
	if _, ok := postAnalyzers[t]; ok {
		log.Fatal("Analyzer is registered twice", log.String("type", string(t)))
	}
	postAnalyzers[t] = initializer
}

// DeregisterAnalyzer is mainly for testing
func DeregisterAnalyzer(t Type) {
	delete(analyzers, t)
}

// CustomGroup returns a group name for custom analyzers
// This is mainly intended to be used in Aqua products.
type CustomGroup interface {
	Group() Group
}

// StaticPathAnalyzer is an interface for analyzers that can specify static file paths
// instead of traversing the entire filesystem.
type StaticPathAnalyzer interface {
	// StaticPaths returns a list of static file paths to analyze
	StaticPaths() []string
}

type Opener func() (xio.ReadSeekCloserAt, error)

type AnalyzerGroup struct {
	logger        *log.Logger
	analyzers     []analyzer
	postAnalyzers []PostAnalyzer
	// deferredAnalyzers are per-file analyzers (executable + the language
	// analyzers) that run after OS package detection so that files owned by an
	// OS package are never opened or parsed. See DeferredAnalyze. It holds
	// analyzers only when AnalyzerOptions.DeferApplicationAnalyzers is set.
	deferredAnalyzers []analyzer
	filePatterns      map[Type]FilePatterns
	detectionPriority ftypes.DetectionPriority
	parallel          int
}

///////////////////////////
// Analyzer input/output //
///////////////////////////

type AnalysisInput struct {
	Dir      string
	FilePath string
	Info     os.FileInfo
	Content  xio.ReadSeekerAt

	Options AnalysisOptions
}

type PostAnalysisInput struct {
	FS           fs.FS
	FilePatterns FilePatterns
	Options      AnalysisOptions
}

type FilePatterns []*regexp.Regexp

func (f FilePatterns) Match(filePath string) bool {
	for _, pattern := range f {
		if pattern.MatchString(filePath) {
			return true
		}
	}
	return false
}

type AnalysisOptions struct {
	Offline             bool
	OfflineJar          bool
	FileChecksum        bool
	FileChecksumJar     bool
	WalkErrCallback     func(string, error) error
	AnalyzerTimeout     time.Duration
	PostAnalyzerTimeout time.Duration

	// MavenMirrors maps a Maven repository URL to an ordered list of fallback mirror URLs.
	MavenMirrors map[string][]string
}

type AnalysisResult struct {
	m                    sync.Mutex
	OS                   ftypes.OS
	Repository           *ftypes.Repository
	PackageInfos         []ftypes.PackageInfo
	Applications         []ftypes.Application
	Misconfigurations    []ftypes.Misconfiguration
	Secrets              []ftypes.Secret
	Licenses             []ftypes.LicenseFile
	CryptoAssets         []ftypes.CryptoAsset
	SystemInstalledFiles []string // A list of files installed by OS package manager

	// Digests contains SHA-256 digests of unpackaged files
	// used to search for SBOM attestation.
	Digests map[string]string

	// For Red Hat
	BuildInfo *ftypes.BuildInfo

	// CustomResources hold analysis results from custom analyzers.
	// It is for extensibility and not used in OSS.
	CustomResources []ftypes.CustomResource
}

func NewAnalysisResult() *AnalysisResult {
	result := new(AnalysisResult)
	return result
}

func (r *AnalysisResult) isEmpty() bool {
	return lo.IsEmpty(r.OS) && r.Repository == nil && len(r.PackageInfos) == 0 && len(r.Applications) == 0 &&
		len(r.Misconfigurations) == 0 && len(r.Secrets) == 0 && len(r.Licenses) == 0 && len(r.CryptoAssets) == 0 && len(r.SystemInstalledFiles) == 0 &&
		r.BuildInfo == nil && len(r.Digests) == 0 && len(r.CustomResources) == 0
}

func (r *AnalysisResult) Sort() {
	// OS packages
	sort.Slice(r.PackageInfos, func(i, j int) bool {
		return r.PackageInfos[i].FilePath < r.PackageInfos[j].FilePath
	})

	for _, pi := range r.PackageInfos {
		sort.Sort(pi.Packages)
	}

	// Language-specific packages
	sort.Slice(r.Applications, func(i, j int) bool {
		if r.Applications[i].FilePath != r.Applications[j].FilePath {
			return r.Applications[i].FilePath < r.Applications[j].FilePath
		}
		return r.Applications[i].Type < r.Applications[j].Type
	})

	for _, app := range r.Applications {
		sort.Sort(app.Packages)
	}

	// Custom resources
	sort.Slice(r.CustomResources, func(i, j int) bool {
		return r.CustomResources[i].FilePath < r.CustomResources[j].FilePath
	})

	// Misconfigurations
	sort.Slice(r.Misconfigurations, func(i, j int) bool {
		if r.Misconfigurations[i].FileType != r.Misconfigurations[j].FileType {
			return r.Misconfigurations[i].FileType < r.Misconfigurations[j].FileType
		}
		return r.Misconfigurations[i].FilePath < r.Misconfigurations[j].FilePath
	})

	// Secrets
	sort.Slice(r.Secrets, func(i, j int) bool {
		return r.Secrets[i].FilePath < r.Secrets[j].FilePath
	})
	for _, sec := range r.Secrets {
		sort.Slice(sec.Findings, func(i, j int) bool {
			if sec.Findings[i].RuleID != sec.Findings[j].RuleID {
				return sec.Findings[i].RuleID < sec.Findings[j].RuleID
			}
			return sec.Findings[i].StartLine < sec.Findings[j].StartLine
		})
	}

	// License files
	sort.Slice(r.Licenses, func(i, j int) bool {
		if r.Licenses[i].Type == r.Licenses[j].Type {
			if r.Licenses[i].FilePath == r.Licenses[j].FilePath {
				return r.Licenses[i].Layer.DiffID < r.Licenses[j].Layer.DiffID
			}
			return r.Licenses[i].FilePath < r.Licenses[j].FilePath
		}

		return r.Licenses[i].Type < r.Licenses[j].Type
	})

	// Cryptographic assets
	slices.SortStableFunc(r.CryptoAssets, ftypes.CompareCryptoAssets)
}

func (r *AnalysisResult) Merge(newResult *AnalysisResult) {
	if newResult == nil || newResult.isEmpty() {
		return
	}

	// this struct is accessed by multiple goroutines
	r.m.Lock()
	defer r.m.Unlock()

	r.OS.Merge(newResult.OS)

	if newResult.Repository != nil {
		r.Repository = newResult.Repository
	}

	if len(newResult.PackageInfos) > 0 {
		r.PackageInfos = append(r.PackageInfos, newResult.PackageInfos...)
	}

	if len(newResult.Applications) > 0 {
		normalizeApplicationsLicenses(newResult.Applications)
		r.Applications = append(r.Applications, newResult.Applications...)
	}

	// Merge SHA-256 digests of unpackaged files
	if newResult.Digests != nil {
		r.Digests = lo.Assign(r.Digests, newResult.Digests)
	}

	r.Misconfigurations = append(r.Misconfigurations, newResult.Misconfigurations...)
	r.Secrets = append(r.Secrets, newResult.Secrets...)
	r.Licenses = append(r.Licenses, newResult.Licenses...)
	r.CryptoAssets = append(r.CryptoAssets, newResult.CryptoAssets...)
	r.SystemInstalledFiles = append(r.SystemInstalledFiles, newResult.SystemInstalledFiles...)

	if newResult.BuildInfo != nil {
		if r.BuildInfo == nil {
			r.BuildInfo = newResult.BuildInfo
		} else {
			// We don't need to merge build info here
			// because there is theoretically only one file about build info in each layer.
			if newResult.BuildInfo.Nvr != "" || newResult.BuildInfo.Arch != "" {
				r.BuildInfo.Nvr = newResult.BuildInfo.Nvr
				r.BuildInfo.Arch = newResult.BuildInfo.Arch
			}
			if len(newResult.BuildInfo.ContentSets) > 0 {
				r.BuildInfo.ContentSets = newResult.BuildInfo.ContentSets
			}
		}
	}

	r.CustomResources = append(r.CustomResources, newResult.CustomResources...)
}

// setAnalyzedBy sets the AnalyzedBy field for all packages in the result.
func (r *AnalysisResult) setAnalyzedBy(analyzerType Type) {
	if r == nil {
		return
	}
	for i := range r.PackageInfos {
		for j := range r.PackageInfos[i].Packages {
			r.PackageInfos[i].Packages[j].AnalyzedBy = analyzerType
		}
	}
	for i := range r.Applications {
		for j := range r.Applications[i].Packages {
			r.Applications[i].Packages[j].AnalyzedBy = analyzerType
		}
	}
}

// analyze runs the analyzer and sets AnalyzedBy on the result.
func (ag AnalyzerGroup) analyze(ctx context.Context, a analyzer, input AnalysisInput) (*AnalysisResult, error) {
	result, err := a.Analyze(ctx, input)
	if err != nil {
		return nil, err
	}
	result.setAnalyzedBy(a.Type())
	return result, nil
}

// postAnalyze runs the post-analyzer and sets AnalyzedBy on the result.
// postAnalyze runs a and returns what it found, which is partial when err
// is set.
func (ag AnalyzerGroup) postAnalyze(ctx context.Context, a PostAnalyzer, input PostAnalysisInput) (*AnalysisResult, error) {
	result, err := a.PostAnalyze(ctx, input)
	result.setAnalyzedBy(a.Type())
	return result, err
}

func belongToGroup(groupName Group, analyzerType Type, disabledAnalyzers []Type, analyzer any) bool {
	if slices.Contains(disabledAnalyzers, analyzerType) {
		return false
	}

	analyzerGroupName := GroupBuiltin
	if cg, ok := analyzer.(CustomGroup); ok {
		analyzerGroupName = cg.Group()
	}
	if analyzerGroupName != groupName {
		return false
	}

	return true
}

func normalizeApplicationsLicenses(applications []ftypes.Application) {
	for i, app := range applications {
		for j, pkg := range app.Packages {
			applications[i].Packages[j].Licenses = licensing.NormalizeLicenses(pkg.Licenses)
		}
	}
}

const separator = ":"

func NewAnalyzerGroup(opts AnalyzerOptions) (AnalyzerGroup, error) {
	groupName := opts.Group
	if groupName == "" {
		groupName = GroupBuiltin
	}

	group := AnalyzerGroup{
		logger:            log.WithPrefix("analyzer"),
		filePatterns:      make(map[Type]FilePatterns),
		detectionPriority: opts.DetectionPriority,
		parallel:          opts.Parallel,
	}
	for _, p := range opts.FilePatterns {
		// e.g. "dockerfile:my_dockerfile_*"
		s := strings.SplitN(p, separator, 2)
		if len(s) != 2 {
			return group, xerrors.Errorf("invalid file pattern (%s) expected format: \"fileType:regexPattern\" e.g. \"dockerfile:my_dockerfile_*\"", p)
		}

		fileType, pattern := s[0], s[1]
		r, err := regexp.Compile(pattern)
		if err != nil {
			return group, xerrors.Errorf("invalid file regexp (%s): %w", p, err)
		}

		group.filePatterns[Type(fileType)] = append(group.filePatterns[Type(fileType)], r)
	}

	for _, analyzerType := range osFirst(analyzers) {
		a := analyzers[analyzerType]
		if !belongToGroup(groupName, analyzerType, opts.DisabledAnalyzers, a) {
			continue
		}
		// Initialize only scanners that have Init()
		if ini, ok := a.(Initializer); ok {
			if err := ini.Init(opts); err != nil {
				return AnalyzerGroup{}, xerrors.Errorf("analyzer initialization error: %w", err)
			}
		}
		// Application/language analyzers may be deferred until after OS
		// detection (see DeferredAnalyze), so that package-owned files are
		// skipped. OS analyzers stay inline because they populate
		// SystemInstalledFiles.
		if opts.DeferApplicationAnalyzers && slices.Contains(TypeDeferred, analyzerType) {
			group.deferredAnalyzers = append(group.deferredAnalyzers, a)
		} else {
			group.analyzers = append(group.analyzers, a)
		}
	}

	for _, analyzerType := range osFirst(postAnalyzers) {
		init := postAnalyzers[analyzerType]
		a, err := init(opts)
		if err != nil {
			return AnalyzerGroup{}, xerrors.Errorf("post-analyzer init error: %w", err)
		}
		if !belongToGroup(groupName, analyzerType, opts.DisabledAnalyzers, a) {
			continue
		}
		group.postAnalyzers = append(group.postAnalyzers, a)
	}

	return group, nil
}

// osFirst returns the types of m sorted by name, with the OS analyzers
// first. Analyzers run in this order, so that the files OS packages
// installed are known before the other post-analyzers filter their input,
// and a deferred file goes to the same analyzer first in every scan.
func osFirst[V any](m map[Type]V) []Type {
	return slices.SortedFunc(maps.Keys(m), func(a, b Type) int {
		if aOS, bOS := slices.Contains(TypeOSes, a), slices.Contains(TypeOSes, b); aOS != bOS {
			if aOS {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})
}

type Versions struct {
	Analyzers     map[string]int
	PostAnalyzers map[string]int
}

// AnalyzerVersions returns analyzer version identifier used for cache keys.
func (ag AnalyzerGroup) AnalyzerVersions() Versions {
	analyzerVersions := make(map[string]int)
	for _, a := range ag.analyzers {
		analyzerVersions[string(a.Type())] = a.Version()
	}
	for _, a := range ag.deferredAnalyzers {
		analyzerVersions[string(a.Type())] = a.Version()
	}
	postAnalyzerVersions := make(map[string]int)
	for _, a := range ag.postAnalyzers {
		postAnalyzerVersions[string(a.Type())] = a.Version()
	}
	return Versions{
		Analyzers:     analyzerVersions,
		PostAnalyzers: postAnalyzerVersions,
	}
}

// AnalyzeFile determines which files are required by the analyzers based on the file name and attributes,
// and passes only those files to the analyzer for analysis.
// This function may be called concurrently and must be thread-safe.
func (ag AnalyzerGroup) AnalyzeFile(ctx context.Context, eg *errgroup.Group, limit *semaphore.Weighted, result *AnalysisResult,
	dir, filePath string, info os.FileInfo, opener Opener, disabled []Type, opts AnalysisOptions) error {
	if info.IsDir() {
		return nil
	}

	// filepath extracted from tar file doesn't have the prefix "/"
	cleanPath := strings.TrimLeft(filePath, "/")

	for _, a := range ag.analyzers {
		// Skip disabled analyzers
		if slices.Contains(disabled, a.Type()) {
			continue
		}

		if !ag.filePatterns[a.Type()].Match(cleanPath) && !a.Required(cleanPath, info) {
			continue
		}
		rc, err := opener()
		if errors.Is(err, fs.ErrPermission) {
			ag.logger.Debug("Permission error", log.FilePath(filePath))
			break
		} else if err != nil {
			if opts.WalkErrCallback != nil {
				if errCb := opts.WalkErrCallback(filePath, err); errCb == nil {
					break
				}
			}
			return xerrors.Errorf("unable to open %s: %w", filePath, err)
		}

		if err = limit.Acquire(ctx, 1); err != nil {
			// The goroutine below (which closes rc) is not started on this path,
			// so close the opened file here to avoid leaking the handle.
			_ = rc.Close()
			return xerrors.Errorf("semaphore acquire: %w", err)
		}

		eg.Go(func() error {
			defer limit.Release(1)
			defer rc.Close()

			ret, analyzeErr := ag.analyze(ctx, a, AnalysisInput{
				Dir:      dir,
				FilePath: filePath,
				Info:     info,
				Content:  rc,
				Options:  opts,
			})
			if analyzeErr != nil {
				var userErr *types.UserError
				switch {
				case errors.Is(analyzeErr, fos.AnalyzeOSError):
					// The OS could not be detected.
				case errors.Is(analyzeErr, context.DeadlineExceeded):
					return xerrors.Errorf("analyzer timed out: %w", analyzeErr)
				case errors.As(analyzeErr, &userErr):
					// User-facing errors (e.g. remote rate limit) should abort the scan
					// rather than be silently swallowed, since continuing would yield
					// incomplete results without the user noticing.
					return analyzeErr
				default:
					ag.logger.Debug("Analysis error", log.Err(analyzeErr))
					return nil
				}
			}
			result.Merge(ret)
			return nil
		})
	}

	return nil
}

// RequiredPostAnalyzers returns a list of analyzer types that require the given file.
func (ag AnalyzerGroup) RequiredPostAnalyzers(filePath string, info os.FileInfo) []Type {
	if info.IsDir() {
		return nil
	}
	var postAnalyzerTypes []Type
	for _, a := range ag.postAnalyzers {
		if ag.filePatterns[a.Type()].Match(filePath) || a.Required(filePath, info) {
			postAnalyzerTypes = append(postAnalyzerTypes, a.Type())
		}
	}
	return postAnalyzerTypes
}

// RequiredDeferredAnalyzers returns the deferred (application/language) analyzer
// types that require the given file, so the walker links it into the composite
// FS for post-walk analysis. Deferred analyzers cannot run inline because the
// set of OS-package-owned files is unknown until the walk completes.
func (ag AnalyzerGroup) RequiredDeferredAnalyzers(filePath string, info os.FileInfo) []Type {
	if info.IsDir() {
		return nil
	}
	var deferredTypes []Type
	for _, a := range ag.deferredAnalyzers {
		if ag.filePatterns[a.Type()].Match(filePath) || a.Required(filePath, info) {
			deferredTypes = append(deferredTypes, a.Type())
		}
	}
	return deferredTypes
}

// PostAnalyze passes a virtual filesystem containing only required files
// and passes it to the respective post-analyzer.
// The obtained results are merged into the "result".
// This function may be called concurrently and must be thread-safe.
func (ag AnalyzerGroup) PostAnalyze(ctx context.Context, compositeFS *CompositeFS, result *AnalysisResult,
	opts AnalysisOptions) error {
	var errs error
	skipped := mapfs.NewPathSet()
	ag.skip(skipped, result)
	for _, a := range ag.postAnalyzers {
		fsys, ok := compositeFS.Get(a.Type())
		if !ok {
			continue
		}
		// Some analyzers work before they check the context, so stop here
		// once it is done.
		if err := ctx.Err(); err != nil {
			return errors.Join(errs, xerrors.Errorf("post analysis stopped before %s: %w", a.Type(), err))
		}

		filteredFS := fsys.Without(skipped)
		res, err := ag.postAnalyzeWithTimeout(ctx, a, PostAnalysisInput{
			FS:           filteredFS,
			FilePatterns: ag.filePatterns[a.Type()],
			Options:      opts,
		}, opts.PostAnalyzerTimeout)
		if err != nil {
			if !errors.Is(err, context.DeadlineExceeded) {
				return xerrors.Errorf("post analysis error: %w", err)
			}
			appCount := 0
			if res != nil {
				appCount = len(res.Applications)
			}
			err = xerrors.Errorf("%s post analysis timeout after %d results: %w", a.Type(), appCount, err)
			errs = errors.Join(errs, err)
		}
		// A timed out analyzer still returns what it found.
		result.Merge(res)
		ag.skip(skipped, res)
	}
	return errs
}

// mergedUsrDirs are the directories of the root that a merged /usr turns into
// symbolic links to their namesakes under usr.
var mergedUsrDirs = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// MergedUsrPaths returns the path under usr of each of files that lies in a
// directory a merged /usr links there. Packages that ship files under /bin,
// /sbin and /lib list them there, as the coreutils of Debian 12 lists /bin/ls,
// and the walk of a merged root reaches them under usr.
func MergedUsrPaths(files []string) []string {
	var paths []string
	for _, f := range files {
		rel := strings.TrimPrefix(f, "/")
		if dir, _, ok := strings.Cut(rel, "/"); ok && slices.Contains(mergedUsrDirs, dir) {
			paths = append(paths, "usr/"+rel)
		}
	}
	return paths
}

// skip adds to skipped the files the post and deferred analyzers leave out:
// the files r found OS packages installed, under both of their paths on a
// merged /usr, unless the detection priority is comprehensive, and the files
// of the applications in r.
func (ag AnalyzerGroup) skip(skipped *mapfs.PathSet, r *AnalysisResult) {
	if r == nil {
		return
	}
	if ag.detectionPriority != ftypes.PriorityComprehensive {
		// With the comprehensive priority, files installed by the OS package
		// manager are analyzed too. It can lead to false positives and
		// duplicates, but it may be necessary to detect all possible
		// vulnerabilities.
		skipped.Add(r.SystemInstalledFiles...)
		skipped.Add(MergedUsrPaths(r.SystemInstalledFiles)...)
	}
	for _, app := range r.Applications {
		skipped.Add(app.FilePath)
		for _, pkg := range app.Packages {
			// The analysis result could contain packages listed in SBOM.
			// The files of those packages don't have to be analyzed.
			// This is especially helpful for expensive post-analyzers such as the JAR analyzer.
			if pkg.FilePath != "" {
				skipped.Add(pkg.FilePath)
			}
		}
	}
}

func (ag AnalyzerGroup) postAnalyzeWithTimeout(ctx context.Context, a PostAnalyzer, input PostAnalysisInput, t time.Duration) (*AnalysisResult, error) {
	if t > 0 {
		ctx1, cancel := context.WithTimeout(ctx, t)
		defer cancel()
		ctx = ctx1
	}
	return ag.postAnalyze(ctx, a, input)
}

// DeferredAnalyze runs the deferred (application/language) analyzers on the
// composite filesystem after OS detection, filtering out files owned by an OS
// package (SystemInstalledFiles) so they are never opened or parsed. It mirrors
// PostAnalyze; the difference is each deferred analyzer is a per-file analyzer.
// Each file is opened once and goes to the analyzers that require it, in
// order, until one of them reports it. Must run after the walk and
// PostAnalyze, so SystemInstalledFiles is complete (e.g. dpkg is a
// post-analyzer).
func (ag AnalyzerGroup) DeferredAnalyze(ctx context.Context, compositeFS *CompositeFS, result *AnalysisResult, opts AnalysisOptions) error {
	if err := ctx.Err(); err != nil {
		return xerrors.Errorf("deferred analysis stopped: %w", err)
	}
	skipped := mapfs.NewPathSet()
	ag.skip(skipped, result)

	// The tree of each analyzer has one root, the Dir of its files, so a
	// pass reads the trees of one root.
	var passes []*deferredPass
	for _, a := range ag.deferredAnalyzers {
		fsys, ok := compositeFS.Get(a.Type())
		if !ok {
			continue
		}
		fsys = fsys.Without(skipped)
		i := slices.IndexFunc(passes, func(p *deferredPass) bool {
			return p.files.UnderlyingRoot() == fsys.UnderlyingRoot()
		})
		if i < 0 {
			i = len(passes)
			passes = append(passes, &deferredPass{
				files:     mapfs.New(mapfs.WithUnderlyingRoot(fsys.UnderlyingRoot())),
				analyzers: make(map[string][]analyzer),
			})
		}
		p := passes[i]
		p.files.AddAll(fsys)
		for f := range fsys.Files() {
			p.analyzers[f] = append(p.analyzers[f], a)
		}
	}

	if t := opts.PostAnalyzerTimeout; t > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t)
		defer cancel()
	}
	for _, p := range passes {
		found, err := ag.deferredAnalyzePass(ctx, p, opts)
		result.Merge(found)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return xerrors.Errorf("deferred analysis timeout: %w", err)
		case err != nil:
			return xerrors.Errorf("deferred analysis error: %w", err)
		}
	}
	return nil
}

// A deferredPass holds the files of one root and the analyzers of each.
type deferredPass struct {
	files     *mapfs.FS
	analyzers map[string][]analyzer // by path, in the group's order
}

// deferredAnalyzePass runs on each file of p the analyzers listed for its
// path, and returns what they found, which is partial when err is set.
func (ag AnalyzerGroup) deferredAnalyzePass(ctx context.Context, p *deferredPass, opts AnalysisOptions) (*AnalysisResult, error) {
	dir := p.files.UnderlyingRoot()
	onFile := func(path string, info fs.FileInfo, r xio.ReadSeekerAt) (*AnalysisResult, error) {
		found := NewAnalysisResult()
		for i, a := range p.analyzers[path] {
			if i > 0 {
				if _, err := r.Seek(0, io.SeekStart); err != nil {
					return found, xerrors.Errorf("seek error: %w", err)
				}
			}
			res, err := ag.analyze(ctx, a, AnalysisInput{
				Dir:      dir,
				FilePath: path,
				Info:     info,
				Content:  r,
				Options:  opts,
			})
			if err != nil {
				ag.logger.Debug("Deferred analysis error", log.String("analyzer", string(a.Type())),
					log.FilePath(path), log.Err(err))
				continue
			}
			found.Merge(res)
			if reports(res, path) {
				break
			}
		}
		return found, nil
	}
	found := NewAnalysisResult()
	onResult := func(res *AnalysisResult) error {
		found.Merge(res)
		return nil
	}
	err := parallel.WalkDir(ctx, p.files, ".", ag.parallel, onFile, onResult)
	return found, err
}

// reports reports whether r holds an application or package found in the
// file at path.
func reports(r *AnalysisResult, path string) bool {
	if r == nil {
		return false
	}
	for _, app := range r.Applications {
		if app.FilePath == path {
			return true
		}
		for _, pkg := range app.Packages {
			if pkg.FilePath == path {
				return true
			}
		}
	}
	return false
}

// PostAnalyzerFS returns a composite filesystem that contains multiple filesystems for each post-analyzer
func (ag AnalyzerGroup) PostAnalyzerFS() (*CompositeFS, error) {
	return NewCompositeFS()
}

// StaticPaths collects static paths from all enabled analyzers
// It returns the collected paths and a boolean indicating if all enabled analyzers implement StaticPathAnalyzer
func (ag AnalyzerGroup) StaticPaths(disabled []Type) ([]string, bool) {
	var paths []string

	type analyzerType interface{ Type() Type }
	allAnalyzers := append(
		xslices.Map(ag.analyzers, func(a analyzer) analyzerType { return a }),
		xslices.Map(ag.postAnalyzers, func(a PostAnalyzer) analyzerType { return a })...,
	)
	allAnalyzers = append(allAnalyzers, xslices.Map(ag.deferredAnalyzers, func(a analyzer) analyzerType { return a })...)

	for _, a := range allAnalyzers {
		// Skip disabled analyzers
		if slices.Contains(disabled, a.Type()) {
			continue
		}

		// We can't be sure that the file pattern uses a static path.
		// So we don't need to use `StaticPath` logic if any enabled analyzer has a file pattern.
		if _, ok := ag.filePatterns[a.Type()]; ok {
			return nil, false
		}

		// If any analyzer doesn't implement StaticPathAnalyzer, return false
		staticPathAnalyzer, ok := a.(StaticPathAnalyzer)
		if !ok {
			return nil, false
		}

		// Collect paths from StaticPathAnalyzer
		paths = append(paths, staticPathAnalyzer.StaticPaths()...)
	}

	// Remove duplicates
	return lo.Uniq(paths), true
}
