package weblogic

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

// regPatch is a patch as the registry lists it, under one component.
type regPatch struct {
	id, date, status, component string
}

// registry returns a registry.xml shaped as Oracle's installer writes it,
// with feature wls_coreServerComp at base when base is set.
func registry(distribution, base string, patches ...regPatch) *fstest.MapFile {
	var b strings.Builder
	b.WriteString("<?xml version = '1.0' encoding = 'UTF-8' standalone = 'yes'?>\n")
	b.WriteString(`<registry home="/u01/oracle" platform="226" xmlns="http://xmlns.oracle.com/cie/gdr/rgy">` + "\n<distributions>\n")
	fmt.Fprintf(&b, "<distribution status=\"installed\" name=%q version=\"14.1.2.0.0\">\n<features>\n", distribution)
	if base != "" {
		fmt.Fprintf(&b, "<feature status=\"installed\" name=\"wls_coreServerComp\" version=%q><components>\n", base)
		fmt.Fprintf(&b, "<component status=\"installed\" name=\"oracle.wls.core.app.server\" version=%q/>\n", base)
		b.WriteString("</components></feature>\n")
	}
	b.WriteString("<feature status=\"installed\" name=\"fmw_infra\" version=\"14.1.2.0.0\"><components>\n")
	for _, p := range patches {
		status := p.status
		if status == "" {
			status = "installed"
		}
		fmt.Fprintf(&b, "<component status=\"installed\" name=%q version=\"14.1.2.0.0\"><patches>", p.component)
		fmt.Fprintf(&b, "<patch install-date=%q patch-id=%q status=%q/>", p.date, p.id, status)
		b.WriteString("</patches></component>\n")
	}
	b.WriteString("</components></feature>\n</features>\n</distribution>\n</distributions>\n</registry>\n")
	return &fstest.MapFile{Data: []byte(b.String())}
}

// patchDefFile returns a patch-def file for patch id.
func patchDefFile(id, description string, components ...string) *fstest.MapFile {
	var b strings.Builder
	b.WriteString("<?xml version = '1.0' encoding = 'UTF-8' standalone = 'yes'?>\n")
	fmt.Fprintf(&b, "<patch-def unique-patch-id=\"1\" patch-id=%q description=%q rollbackable=\"true\" xmlns=\"http://xmlns.oracle.com/cie/gdr/pch\">\n<components>\n", id, description)
	for _, c := range components {
		fmt.Fprintf(&b, "<component name=%q version=\"14.1.2.0.0\"/>\n", c)
	}
	b.WriteString("</components>\n<buglist><bug>1</bug></buglist>\n</patch-def>\n")
	return &fstest.MapFile{Data: []byte(b.String())}
}

func app(home, version string) types.Application {
	return types.Application{
		Type:     types.WebLogic,
		FilePath: home,
		Packages: types.Packages{
			{
				ID:         "oracle/weblogic-server@" + version,
				Name:       "oracle/weblogic-server",
				Version:    version,
				Maintainer: "Oracle Corporation",
				FilePath:   home,
				Identifier: types.PkgIdentifier{
					PURL: &packageurl.PackageURL{
						Type:      packageurl.TypeGeneric,
						Namespace: "oracle",
						Name:      "weblogic-server",
						Version:   version,
					},
				},
			},
		},
	}
}

func TestWebLogicAnalyzer_PostAnalyze(t *testing.T) {
	const (
		home = "opt/oracle/products"
		reg  = home + "/inventory/registry.xml"
		pd   = home + "/inventory/patches/"
		wls  = "oracle.wls.core.app.server"
		jrf  = "oracle.javavm.jrf"
	)
	psu := regPatch{id: "38312345", date: "2026-07-02T10:00:00.000Z", component: wls}
	for _, tt := range []struct {
		name  string
		files fstest.MapFS
		want  []types.Application
	}{
		{
			name: "PSU",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.2.0.0", psu),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
			},
			want: []types.Application{app(home, "14.1.2.0.260622")},
		},
		{
			name: "short PSU description",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.1.0.0", regPatch{id: "34012345", date: "2022-05-01T10:00:00.000Z", component: wls}),
				pd + "34012345.xml": patchDefFile("34012345", "WLS PSU 14.1.1.0.220329", wls),
			},
			want: []types.Application{app(home, "14.1.1.0.220329")},
		},
		{
			name: "Fusion Middleware Infrastructure with a one-off",
			files: fstest.MapFS{
				reg: registry("Infrastructure", "14.1.2.0.0", psu,
					regPatch{id: "37000001", date: "2026-07-03T10:00:00.000Z", component: jrf}),
				pd + "38312345.xml": patchDefFile("38312345", "WebLogic Server Patch Set Update 14.1.2.0.260622", wls),
				pd + "37000001.xml": patchDefFile("37000001", "One-off", jrf),
			},
			want: []types.Application{app(home, "14.1.2.0.260622")},
		},
		{
			name: "several PSUs",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "14.1.2.0.0", psu,
					regPatch{id: "37912345", date: "2026-06-01T10:00:00.000Z", component: wls}),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
				pd + "37912345.xml": patchDefFile("37912345", "WLS PATCH SET UPDATE 14.1.2.0.260524", wls),
			},
			want: []types.Application{app(home, "14.1.2.0.260622")},
		},
		{
			name: "superseded PSU",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "14.1.2.0.0",
					regPatch{id: "38312345", date: "2026-07-02T10:00:00.000Z", status: "superseded", component: wls},
					regPatch{id: "37912345", date: "2026-06-01T10:00:00.000Z", component: wls}),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
				pd + "37912345.xml": patchDefFile("37912345", "WLS PATCH SET UPDATE 14.1.2.0.260524", wls),
			},
			want: []types.Application{app(home, "14.1.2.0.260524")},
		},
		{
			name: "PSU listed with its patch-def missing",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "14.1.2.0.0", psu),
			},
		},
		{
			name: "patch without a patch-def after the PSU",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "14.1.2.0.0", psu,
					regPatch{id: "38999999", date: "2026-08-20T10:00:00.000Z", component: jrf}),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
			},
		},
		{
			name: "patch without a patch-def before the PSU",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "14.1.2.0.0", psu,
					regPatch{id: "36999999", date: "2026-01-20T10:00:00.000Z", component: jrf}),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
			},
			want: []types.Application{app(home, "14.1.2.0.260622")},
		},
		{
			name: "PSU of another base",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.2.0.0", psu),
				pd + "38312345.xml": patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.1.0.260622", wls),
			},
		},
		{
			name: "no patch",
			files: fstest.MapFS{
				reg: registry("WebLogicServer_Quick", "12.2.1.4.0"),
			},
			want: []types.Application{app(home, "12.2.1.4.0")},
		},
		{
			name: "JRF one-offs only",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "12.2.1.4.0", regPatch{id: "26051289", date: "2017-12-07T22:47:47.333Z", component: jrf}),
				pd + "26051289.xml": patchDefFile("26051289", "One-off", jrf),
			},
			want: []types.Application{app(home, "12.2.1.4.0")},
		},
		{
			name: "one-off without a patch-def",
			files: fstest.MapFS{
				reg: registry("WebLogicServer", "12.2.1.4.0", regPatch{id: "26051289", date: "2017-12-07T22:47:47.333Z", component: jrf}),
			},
		},
		{
			name: "Coherence patch",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.2.0.0", regPatch{id: "38100001", date: "2026-07-02T10:00:00.000Z", component: "oracle.coherence"}),
				pd + "38100001.xml": patchDefFile("38100001", "Coherence 14.1.2.0.3 Cumulative Patch", "oracle.coherence"),
			},
			want: []types.Application{app(home, "14.1.2.0.0")},
		},
		{
			name: "WebLogic one-off",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.2.0.0", regPatch{id: "38200001", date: "2026-07-02T10:00:00.000Z", component: wls}),
				pd + "38200001.xml": patchDefFile("38200001", "One-off", wls),
			},
		},
		{
			name: "one-off that lists a WebLogic component in its patch-def",
			files: fstest.MapFS{
				reg:                 registry("WebLogicServer", "14.1.2.0.0", regPatch{id: "38200002", date: "2026-07-02T10:00:00.000Z", component: jrf}),
				pd + "38200002.xml": patchDefFile("38200002", "One-off", jrf, wls),
			},
		},
		{
			name: "Oracle HTTP Server home",
			files: fstest.MapFS{
				reg: registry("OHS", ""),
			},
		},
		{
			name: "malformed registry",
			files: fstest.MapFS{
				reg: &fstest.MapFile{Data: []byte("<registry><distributions>")},
			},
		},
		{
			name: "two homes",
			files: fstest.MapFS{
				"u01/oracle/inventory/registry.xml": registry("WebLogicServer", "15.1.1.0.0"),
				reg:                                 registry("WebLogicServer", "14.1.2.0.0", psu),
				pd + "38312345.xml":                 patchDefFile("38312345", "WLS PATCH SET UPDATE 14.1.2.0.260622", wls),
			},
			want: []types.Application{app(home, "14.1.2.0.260622"), app("u01/oracle", "15.1.1.0.0")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := newWebLogicAnalyzer(analyzer.AnalyzerOptions{})
			require.NoError(t, err)
			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{FS: tt.files})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.Applications)
		})
	}
}

type fileInfo struct {
	size int64
	mode fs.FileMode
}

func (fi fileInfo) Name() string       { return "" }
func (fi fileInfo) Size() int64        { return fi.size }
func (fi fileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi fileInfo) ModTime() time.Time { return time.Time{} }
func (fi fileInfo) IsDir() bool        { return fi.mode.IsDir() }
func (fi fileInfo) Sys() any           { return nil }

func TestWebLogicAnalyzer_Required(t *testing.T) {
	for _, tt := range []struct {
		name     string
		filePath string
		info     fileInfo
		want     bool
	}{
		{"registry", "opt/oracle/products/inventory/registry.xml", fileInfo{size: 140762, mode: 0o640}, true},
		{"large registry", "opt/oracle/products/inventory/registry.xml", fileInfo{size: maxRegistrySize + 1, mode: 0o640}, false},
		{"registry as a FIFO", "opt/oracle/products/inventory/registry.xml", fileInfo{mode: fs.ModeNamedPipe | 0o640}, false},
		{"patch-def", "opt/oracle/products/inventory/patches/38312345.xml", fileInfo{size: 574, mode: 0o640}, true},
		{"large patch-def", "opt/oracle/products/inventory/patches/38312345.xml", fileInfo{size: maxPatchSize + 1, mode: 0o640}, false},
		{"other file in patches", "opt/oracle/products/inventory/patches/readme.xml", fileInfo{size: 10, mode: 0o640}, false},
		{"registry elsewhere", "opt/oracle/products/registry.xml", fileInfo{size: 10, mode: 0o640}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := webLogicAnalyzer{}
			assert.Equal(t, tt.want, a.Required(tt.filePath, tt.info))
		})
	}
}
