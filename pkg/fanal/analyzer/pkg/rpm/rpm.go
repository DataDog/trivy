package rpm

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/samber/lo"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	xstrings "github.com/aquasecurity/trivy/pkg/x/strings"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeRpm, newRPMPostAnalyzer)
}

func newRPMPostAnalyzer(opts analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	a := newRPMPkgAnalyzer()
	a.thirdPartyFiles = opts.PackageFiles
	return a, nil
}

const version = 6

// walSuffix ends the name of the write-ahead log SQLite keeps beside a
// database, which holds the transactions rpm commits until a checkpoint.
const walSuffix = "-wal"

var (
	requiredFiles = []string{
		// Berkeley DB
		"usr/lib/sysimage/rpm/Packages",
		"var/lib/rpm/Packages",

		// NDB
		"usr/lib/sysimage/rpm/Packages.db",
		"var/lib/rpm/Packages.db",

		// SQLite3
		"usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm/rpmdb.sqlite",

		// rpm-ostree systems, such as CoreOS and RHEL for Edge, keep the
		// database under usr/share/rpm, which var/lib/rpm may link to.
		"usr/share/rpm/Packages",
		"usr/share/rpm/Packages.db",
		"usr/share/rpm/rpmdb.sqlite",
	}

	// staticPaths are the databases and the write-ahead logs of the SQLite
	// ones.
	staticPaths = append(slices.Clone(requiredFiles), lo.FilterMap(requiredFiles, func(p string, _ int) (string, bool) {
		return p + walSuffix, strings.HasSuffix(p, ".sqlite")
	})...)

	errUnexpectedNameFormat = xerrors.New("unexpected name format")
)

var osVendors = []string{
	"Amazon Linux",          // Amazon Linux 1
	"Amazon.com",            // Amazon Linux 2
	"CentOS",                // CentOS
	"Fedora Project",        // Fedora
	"Oracle America",        // Oracle Linux
	"Red Hat",               // Red Hat
	"AlmaLinux",             // AlmaLinux
	"CloudLinux",            // AlmaLinux
	"VMware",                // Photon OS
	"SUSE",                  // SUSE Linux Enterprise
	"openSUSE",              // openSUSE
	"Microsoft Corporation", // CBL-Mariner
	"Rocky",                 // Rocky Linux
}

type rpmPkgAnalyzer struct {
	// thirdPartyFiles lists the installed files of third-party packages too.
	thirdPartyFiles bool
}

func newRPMPkgAnalyzer() *rpmPkgAnalyzer {
	return &rpmPkgAnalyzer{}
}

type RPMDB interface {
	ListPackages() ([]*rpmdb.PackageInfo, error)
}

// PostAnalyze lists the packages of each rpm database in input.FS, with the
// transactions the write-ahead log of a SQLite one commits: the databases at
// their usual paths, then those the file patterns of rpm match. A database that
// fails to parse is logged and left out, so that the other analyzers still
// run.
func (a rpmPkgAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	ctx = log.WithContextPrefix(ctx, "rpm")
	names := slices.Clone(requiredFiles)
	if len(input.FilePatterns) > 0 {
		err := fs.WalkDir(input.FS, ".", func(name string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.HasSuffix(name, walSuffix) && !slices.Contains(requiredFiles, name) {
				names = append(names, name)
			}
			return err
		})
		if err != nil {
			return nil, xerrors.Errorf("failed to walk the rpm databases: %w", err)
		}
	}

	var result analyzer.AnalysisResult
	for _, name := range names {
		pkgs, installedFiles, err := a.parseDatabase(ctx, input.FS, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			log.DebugContext(ctx, "Unable to parse the rpm database", log.FilePath(name), log.Err(err))
			continue
		}
		result.PackageInfos = append(result.PackageInfos, types.PackageInfo{
			FilePath: name,
			Packages: pkgs,
		})
		result.SystemInstalledFiles = append(result.SystemInstalledFiles, installedFiles...)
	}
	return &result, nil
}

// parseDatabase lists the packages of the rpm database name in fsys, and the
// installed files of the vendor packages among them.
func (a rpmPkgAnalyzer) parseDatabase(ctx context.Context, fsys fs.FS, name string) (types.Packages, []string, error) {
	dir, path, err := copyDatabase(ctx, fsys, name)
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)

	// rpm-python 4.11.3 rpm-4.11.3-35.el7.src.rpm
	// Extract binary package names because RHSA refers to binary package names.
	db, err := rpmdb.Open(path)
	if err != nil {
		return nil, nil, xerrors.Errorf("failed to open RPM DB: %w", err)
	}
	defer db.Close()

	return a.listPkgs(ctx, db)
}

func (a rpmPkgAnalyzer) listPkgs(ctx context.Context, db RPMDB) (types.Packages, []string, error) {
	// equivalent:
	//   new version: rpm -qa --qf "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{SOURCERPM} %{ARCH}\n"
	//   old version: rpm -qa --qf "%{NAME} %{EPOCH} %{VERSION} %{RELEASE} %{SOURCERPM} %{ARCH}\n"
	pkgList, err := db.ListPackages()
	if err != nil {
		return nil, nil, xerrors.Errorf("failed to list packages: %w", err)
	}

	var pkgs []types.Package
	var installedFiles []string
	provides := make(map[string]string)
	for _, pkg := range pkgList {
		arch := pkg.Arch
		if arch == "" {
			arch = "None"
		}

		// parse source rpm
		var srcName, srcVer, srcRel string
		if pkg.SourceRpm != "(none)" && pkg.SourceRpm != "" {
			// source epoch is not included in SOURCERPM
			srcName, srcVer, srcRel, err = splitFileName(pkg.SourceRpm)
			if err != nil {
				log.DebugContext(ctx, "Invalid Source RPM Found", log.String("sourcerpm", pkg.SourceRpm))
			}
		}

		// Vendor packages list their files, and third-party packages too with
		// the PackageFiles option. The files of vendor packages alone go into
		// SystemInstalledFiles, which the application analyzers skip: a
		// third-party package can install language packages that they must
		// still report.
		vendor := packageProvidedByVendor(pkg)
		repo := types.PackageRepository{
			Class: types.RepositoryClassThirdParty,
		}
		if vendor {
			repo.Class = types.RepositoryClassOfficial
		}
		var files []string
		if vendor || a.thirdPartyFiles {
			files, err = pkg.InstalledFileNames()
			if err != nil && vendor {
				return nil, nil, xerrors.Errorf("unable to get installed files: %w", err)
			} else if err != nil {
				log.DebugContext(ctx, "Unable to get the installed files of a third-party package",
					log.String("name", pkg.Name), log.Err(err))
				files = nil
			}
		}
		for i, file := range files {
			files[i] = filepath.ToSlash(file)
		}

		// RPM DB uses MD5 digest
		// https://rpm-software-management.github.io/rpm/manual/tags.html#signatures-and-digests
		var d digest.Digest
		if pkg.SigMD5 != "" {
			d = digest.NewDigestFromString(digest.MD5, pkg.SigMD5)
		}

		var licenses []string
		if pkg.License != "" {
			licenses = []string{pkg.License}
		}

		p := types.Package{
			ID:              fmt.Sprintf("%s@%s-%s.%s", pkg.Name, pkg.Version, pkg.Release, pkg.Arch),
			Name:            pkg.Name,
			Epoch:           pkg.EpochNum(),
			Version:         pkg.Version,
			Release:         pkg.Release,
			Arch:            arch,
			SrcName:         srcName,
			SrcEpoch:        pkg.EpochNum(), // NOTE: use epoch of binary package as epoch of src package
			SrcVersion:      srcVer,
			SrcRelease:      srcRel,
			Modularitylabel: pkg.Modularitylabel,
			Licenses:        licenses,
			DependsOn:       pkg.Requires, // Will be replaced with package IDs
			Maintainer:      pkg.Vendor,
			Repository:      repo,
			Digest:          d,
			InstalledFiles:  files,
		}
		pkgs = append(pkgs, p)
		if vendor {
			installedFiles = append(installedFiles, files...)
		}

		// It contains mappings between package-providing files and package IDs
		// e.g.
		//	"libc.so.6()(64bit)" => "glibc-2.12-1.212.el6.x86_64"
		//  "rtld(GNU_HASH)"     => "glibc-2.12-1.212.el6.x86_64"
		for _, provide := range pkg.Provides {
			provides[provide] = p.ID
		}
	}

	// Replace required files with package IDs
	consolidateDependencies(pkgs, provides)

	return pkgs, installedFiles, nil
}

func (a rpmPkgAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return slices.Contains(staticPaths, filePath)
}

func (a rpmPkgAnalyzer) Type() analyzer.Type {
	return analyzer.TypeRpm
}

func (a rpmPkgAnalyzer) Version() int {
	return version
}

// StaticPaths returns a list of static file paths to analyze
func (a rpmPkgAnalyzer) StaticPaths() []string {
	return staticPaths
}

// splitFileName returns a name, version, release, epoch, arch:
//
//	e.g.
//		foo-1.0-1.i386.rpm => foo, 1.0, 1, i386
//		1:bar-9-123a.ia64.rpm => bar, 9, 123a, 1, ia64
//
// https://github.com/rpm-software-management/yum/blob/043e869b08126c1b24e392f809c9f6871344c60d/rpmUtils/miscutils.py#L301
func splitFileName(filename string) (name, ver, rel string, err error) {
	filename = strings.TrimSuffix(filename, ".rpm")

	nvr, _, found := xstrings.CutLast(filename, ".") // Trim arch
	if !found {
		return "", "", "", errUnexpectedNameFormat
	}

	nv, rel, found := xstrings.CutLast(nvr, "-")
	if !found {
		return "", "", "", errUnexpectedNameFormat
	}

	name, ver, found = xstrings.CutLast(nv, "-")
	if !found {
		return "", "", "", errUnexpectedNameFormat
	}

	return name, ver, rel, nil
}

func packageProvidedByVendor(pkg *rpmdb.PackageInfo) bool {
	if pkg.Vendor == "" {
		// Official Amazon packages may not contain `Vendor` field:
		// https://github.com/aquasecurity/trivy/issues/5887
		return strings.Contains(pkg.Release, "amzn")
	}

	for _, vendor := range osVendors {
		if strings.HasPrefix(pkg.Vendor, vendor) {
			return true
		}
	}

	return false
}

func consolidateDependencies(pkgs []types.Package, provides map[string]string) {
	for i := range pkgs {
		// e.g. "libc.so.6()(64bit)" => "glibc-2.12-1.212.el6.x86_64"
		pkgs[i].DependsOn = lo.FilterMap(pkgs[i].DependsOn, func(d string, _ int) (string, bool) {
			if pkgID, ok := provides[d]; ok && pkgs[i].ID != pkgID {
				return pkgID, true
			}
			return "", false
		})
		sort.Strings(pkgs[i].DependsOn)
		pkgs[i].DependsOn = slices.Compact(pkgs[i].DependsOn)

		if len(pkgs[i].DependsOn) == 0 {
			pkgs[i].DependsOn = nil
		}
	}
}
