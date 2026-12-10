// Package weblogic reports Oracle WebLogic Server homes, at the patch set
// update (PSU) their inventory records.
package weblogic

import (
	"context"
	"encoding/xml"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeWebLogic, newWebLogicAnalyzer)
}

const (
	version = 1

	registryFile = "inventory/registry.xml"
	patchesDir   = "inventory/patches/"

	// The registry of a Fusion Middleware Infrastructure home holds a few
	// MB, and each patch-def a few hundred bytes.
	maxRegistrySize = 16 << 20
	maxPatchSize    = 1 << 20

	// coreFeature is the registry feature of WebLogic Server itself.
	coreFeature = "wls_coreServerComp"

	vendor = "Oracle Corporation"
	name   = "oracle/weblogic-server"
)

var (
	// psuRe matches the description of a WebLogic PSU, as in "WLS PATCH SET
	// UPDATE 14.1.1.0.240626" or "WLS PSU 14.1.1.0.220329": the base
	// version without its last segment, then the build date as YYMMDD.
	psuRe   = regexp.MustCompile(`(?i)\b(?:WLS|WEBLOGIC(?:\s+SERVER)?)\s+(?:PATCH\s+SET\s+UPDATE|PSU|STACK\s+PATCH\s+BUNDLE|SPB)\b[^0-9]*(\d+\.\d+\.\d+\.\d+)\.(\d{6})\b`)
	patchRe = regexp.MustCompile(`^[0-9]+\.xml$`)
)

// installedPatch is a patch the registry lists as installed.
type installedPatch struct {
	date  string // install date, as an RFC 3339 timestamp
	wls   bool   // the patch touches a WebLogic component
	def   bool   // its patch-def was read
	psu   string // the version its description gives, for a PSU
	build string // the build date of a PSU, as YYMMDD
}

type webLogicAnalyzer struct {
	logger *log.Logger
}

func newWebLogicAnalyzer(_ analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	return &webLogicAnalyzer{logger: log.WithPrefix("weblogic")}, nil
}

func (a *webLogicAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	var homes []string
	err := fs.WalkDir(input.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.IsDir() && isAt(p, registryFile) {
			homes = append(homes, rootOf(p, registryFile))
		}
		return nil
	})

	var apps []types.Application
	for _, home := range homes {
		if app, ok := a.application(input.FS, home); ok {
			apps = append(apps, app)
		}
	}
	result := &analyzer.AnalysisResult{Applications: apps}
	if err != nil {
		return result, xerrors.Errorf("weblogic walk error: %w", err)
	}
	return result, nil
}

// application reports the WebLogic Server of the Oracle home at home. The
// newest installed PSU gives its version, unless a patch installed after it
// has no readable patch-def. Without a PSU, the home is at its base version
// when no installed patch touches WebLogic and each has a readable
// patch-def. Any other inventory gives no version.
func (a *webLogicAnalyzer) application(fsys fs.FS, home string) (types.Application, bool) {
	regPath := path.Join(home, registryFile)
	base, patches, err := readRegistry(fsys, regPath)
	if err != nil {
		a.logger.Debug("Unable to read the WebLogic registry", log.FilePath(regPath), log.Err(err))
		return types.Application{}, false
	}
	if base == "" {
		return types.Application{}, false
	}
	for _, id := range slices.Sorted(maps.Keys(patches)) {
		p := patches[id]
		defPath := path.Join(home, patchesDir, id+".xml")
		desc, wls, err := readPatchDef(fsys, defPath)
		if err != nil {
			a.logger.Debug("Unable to read a WebLogic patch-def", log.FilePath(defPath), log.Err(err))
			continue
		}
		p.def = true
		p.wls = p.wls || wls
		if m := psuRe.FindStringSubmatch(desc); m != nil {
			if _, err := time.Parse("060102", m[2]); err == nil {
				p.psu, p.build = m[1], m[2]
			}
		}
	}

	var psu *installedPatch
	for _, p := range patches {
		if p.psu != "" && (psu == nil || p.build > psu.build) {
			psu = p
		}
	}
	var ver string
	switch {
	case psu != nil:
		for _, p := range patches {
			if !p.def && p.date > psu.date {
				a.logger.Debug("Unable to tell the WebLogic PSU", log.FilePath(home), slog.String("reason", "a later patch has no readable patch-def"))
				return types.Application{}, false
			}
		}
		if trimLast(base) != psu.psu {
			a.logger.Debug("Unable to tell the WebLogic PSU", log.FilePath(home), slog.String("base", base), slog.String("psu", psu.psu))
			return types.Application{}, false
		}
		ver = psu.psu + "." + psu.build
	default:
		for _, p := range patches {
			if !p.def {
				a.logger.Debug("Unable to tell the WebLogic PSU", log.FilePath(home), slog.String("reason", "a patch has no readable patch-def"))
				return types.Application{}, false
			}
			if p.wls {
				a.logger.Debug("Unable to tell the WebLogic PSU", log.FilePath(home), slog.String("reason", "a WebLogic patch is not a PSU"))
				return types.Application{}, false
			}
		}
		ver = base
	}

	return types.Application{
		Type:     types.WebLogic,
		FilePath: home,
		Packages: types.Packages{
			{
				ID:         dependency.ID(types.WebLogic, name, ver),
				Name:       name,
				Version:    ver,
				Maintainer: vendor,
				FilePath:   home,
				Identifier: types.PkgIdentifier{
					PURL: &packageurl.PackageURL{
						Type:      packageurl.TypeGeneric,
						Namespace: "oracle",
						Name:      "weblogic-server",
						Version:   ver,
					},
				},
			},
		},
	}, true
}

// readRegistry returns the version of WebLogic Server that the registry at
// p records, and the patches it lists as installed, by id.
func readRegistry(fsys fs.FS, p string) (string, map[string]*installedPatch, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()

	var base, component string
	patches := make(map[string]*installedPatch)
	d := xml.NewDecoder(io.LimitReader(f, maxRegistrySize))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return base, patches, nil
		}
		if err != nil {
			return "", nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "feature":
				if attr(t, "name") == coreFeature && attr(t, "status") == "installed" {
					base = attr(t, "version")
				}
			case "component":
				component = attr(t, "name")
			case "patch":
				id := attr(t, "patch-id")
				if attr(t, "status") != "installed" || id == "" {
					break
				}
				ip := patches[id]
				if ip == nil {
					ip = &installedPatch{}
					patches[id] = ip
				}
				ip.date = max(ip.date, attr(t, "install-date"))
				ip.wls = ip.wls || isWebLogic(component)
			}
		case xml.EndElement:
			if t.Name.Local == "component" {
				component = ""
			}
		}
	}
}

// patchDef is the part of a patch-def file the analyzer reads.
type patchDef struct {
	Description string `xml:"description,attr"`
	Components  []struct {
		Name string `xml:"name,attr"`
	} `xml:"components>component"`
}

// readPatchDef returns the description of the patch-def at p, and whether
// the patch touches a WebLogic component.
func readPatchDef(fsys fs.FS, p string) (string, bool, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	var def patchDef
	if err := xml.NewDecoder(io.LimitReader(f, maxPatchSize)).Decode(&def); err != nil {
		return "", false, err
	}
	for _, c := range def.Components {
		if isWebLogic(c.Name) {
			return def.Description, true, nil
		}
	}
	return def.Description, false, nil
}

func isWebLogic(component string) bool {
	return strings.HasPrefix(component, "oracle.wls.")
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// trimLast returns version without its last segment.
func trimLast(version string) string {
	i := strings.LastIndexByte(version, '.')
	if i < 0 {
		return version
	}
	return version[:i]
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

func (a *webLogicAnalyzer) Required(filePath string, info os.FileInfo) bool {
	// Container scans pass FIFOs and sockets, which an open would block on.
	if !info.Mode().IsRegular() {
		return false
	}
	if isAt(filePath, registryFile) {
		return info.Size() <= maxRegistrySize
	}
	dir, file := path.Split(filePath)
	return isAt(strings.TrimSuffix(dir, "/"), strings.TrimSuffix(patchesDir, "/")) &&
		patchRe.MatchString(file) && info.Size() <= maxPatchSize
}

func (a *webLogicAnalyzer) Type() analyzer.Type {
	return analyzer.TypeWebLogic
}

func (a *webLogicAnalyzer) Version() int {
	return version
}
