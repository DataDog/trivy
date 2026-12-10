// Package splunk reports installs of Splunk Universal Forwarder and Splunk
// Enterprise from their version file and manifest.
package splunk

import (
	"bufio"
	"context"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeSplunk, newSplunkAnalyzer)
}

const (
	version = 1

	versionFile = "etc/splunk.version"
	ufAppFile   = "etc/apps/SplunkUniversalForwarder/default/app.conf"

	// maxVersionFileSize bounds etc/splunk.version, which holds four
	// short lines.
	maxVersionFileSize = 4 << 10

	vendor = "Splunk Inc."
)

var (
	// manifestRe matches the manifest at the root of an install, as in
	// splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest.
	manifestRe = regexp.MustCompile(`^(splunkforwarder|splunk)-(\d+(?:\.\d+){1,3})-[0-9a-f]+-.+-manifest$`)
	versionRe  = regexp.MustCompile(`^\d+(?:\.\d+){1,3}$`)
)

// install holds what the analyzer found under one install root.
type install struct {
	version   string
	manifests []string
	ufApp     bool
}

type splunkAnalyzer struct {
	logger *log.Logger
}

func newSplunkAnalyzer(_ analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	return &splunkAnalyzer{logger: log.WithPrefix("splunk")}, nil
}

func (a *splunkAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	installs := make(map[string]*install)
	at := func(root string) *install {
		if installs[root] == nil {
			installs[root] = &install{}
		}
		return installs[root]
	}
	err := fs.WalkDir(input.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch {
		case d.IsDir():
		case isAt(p, versionFile):
			v, err := readVersion(input.FS, p)
			if err != nil {
				a.logger.Debug("Unable to read the Splunk version", log.FilePath(p), log.Err(err))
				return nil
			}
			at(rootOf(p, versionFile)).version = v
		case isAt(p, ufAppFile):
			at(rootOf(p, ufAppFile)).ufApp = true
		case manifestRe.MatchString(path.Base(p)):
			in := at(path.Dir(p))
			in.manifests = append(in.manifests, path.Base(p))
		}
		return nil
	})

	var apps []types.Application
	for _, root := range slices.Sorted(maps.Keys(installs)) {
		if app, ok := a.application(root, installs[root]); ok {
			apps = append(apps, app)
		}
	}
	result := &analyzer.AnalysisResult{Applications: apps}
	if err != nil {
		return result, xerrors.Errorf("splunk walk error: %w", err)
	}
	return result, nil
}

// application reports the install at root. The version comes from
// etc/splunk.version, or from the manifest when the install holds one and
// etc gave none. The product comes from the manifests, then the forwarder's
// app, then the name of root.
func (a *splunkAnalyzer) application(root string, in *install) (types.Application, bool) {
	ver := in.version
	if ver == "" && len(in.manifests) == 1 {
		ver = manifestRe.FindStringSubmatch(in.manifests[0])[2]
	}
	if ver == "" {
		a.logger.Debug("Unable to tell the Splunk version", log.FilePath(root), slog.Int("manifests", len(in.manifests)))
		return types.Application{}, false
	}

	prefixes := make(map[string]bool)
	for _, m := range in.manifests {
		prefixes[manifestRe.FindStringSubmatch(m)[1]] = true
	}
	var product string
	switch {
	case len(prefixes) == 1 && prefixes["splunkforwarder"]:
		product = "universal-forwarder"
	case len(prefixes) == 1 && prefixes["splunk"]:
		product = "enterprise"
	case in.ufApp, path.Base(root) == "splunkforwarder":
		product = "universal-forwarder"
	case path.Base(root) == "splunk":
		product = "enterprise"
	default:
		a.logger.Debug("Unable to tell the Splunk product", log.FilePath(root))
		return types.Application{}, false
	}

	name := "splunk/" + product
	return types.Application{
		Type:     types.Splunk,
		FilePath: root,
		Packages: types.Packages{
			{
				ID:         dependency.ID(types.Splunk, name, ver),
				Name:       name,
				Version:    ver,
				Maintainer: vendor,
				FilePath:   root,
				Identifier: types.PkgIdentifier{
					PURL: &packageurl.PackageURL{
						Type:      packageurl.TypeGeneric,
						Namespace: "splunk",
						Name:      product,
						Version:   ver,
					},
				},
			},
		},
	}, true
}

// readVersion returns the VERSION that the splunk.version file at p holds.
func readVersion(fsys fs.FS, p string) (string, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "VERSION="); ok {
			if !versionRe.MatchString(v) {
				return "", xerrors.Errorf("malformed version %q", v)
			}
			return v, nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", xerrors.New("no VERSION line")
}

// isAt reports whether p names rel inside some directory, or rel itself.
func isAt(p, rel string) bool {
	return p == rel || strings.HasSuffix(p, "/"+rel)
}

// rootOf returns the directory that holds rel at p.
func rootOf(p, rel string) string {
	if p == rel {
		return "."
	}
	return strings.TrimSuffix(p, "/"+rel)
}

func (a *splunkAnalyzer) Required(filePath string, info os.FileInfo) bool {
	// Container scans pass FIFOs and sockets, which an open would block on.
	if !info.Mode().IsRegular() {
		return false
	}
	switch {
	case isAt(filePath, versionFile):
		return info.Size() <= maxVersionFileSize
	case isAt(filePath, ufAppFile):
		return true
	}
	return manifestRe.MatchString(path.Base(filePath))
}

func (a *splunkAnalyzer) Type() analyzer.Type {
	return analyzer.TypeSplunk
}

func (a *splunkAnalyzer) Version() int {
	return version
}
