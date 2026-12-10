package splunk

import (
	"io/fs"
	"testing"
	"testing/fstest"
	"time"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

const versionData = "VERSION=9.4.14\nBUILD=ef36026efe9c\nPRODUCT=splunk\nPLATFORM=Linux-x86_64\n"

func app(root, product, version string) types.Application {
	name := "splunk/" + product
	return types.Application{
		Type:     types.Splunk,
		FilePath: root,
		Packages: types.Packages{
			{
				ID:         name + "@" + version,
				Name:       name,
				Version:    version,
				Maintainer: "Splunk Inc.",
				FilePath:   root,
				Identifier: types.PkgIdentifier{
					PURL: &packageurl.PackageURL{
						Type:      packageurl.TypeGeneric,
						Namespace: "splunk",
						Name:      product,
						Version:   version,
					},
				},
			},
		},
	}
}

func TestSplunkAnalyzer_PostAnalyze(t *testing.T) {
	file := func(data string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(data)} }
	for _, tt := range []struct {
		name  string
		files fstest.MapFS
		want  []types.Application
	}{
		{
			name: "forwarder tarball",
			files: fstest.MapFS{
				"opt/splunkforwarder/etc/splunk.version":                                       file(versionData),
				"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": file(""),
				"opt/splunkforwarder/" + ufAppFile:                                             file("[install]\n"),
			},
			want: []types.Application{app("opt/splunkforwarder", "universal-forwarder", "9.4.14")},
		},
		{
			name: "upgraded forwarder with a stale manifest",
			files: fstest.MapFS{
				"opt/splunkforwarder/etc/splunk.version":                                       file(versionData),
				"opt/splunkforwarder/splunkforwarder-9.4.10-7af2a2e6a5b1-linux-amd64-manifest": file(""),
				"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": file(""),
			},
			want: []types.Application{app("opt/splunkforwarder", "universal-forwarder", "9.4.14")},
		},
		{
			name: "enterprise",
			files: fstest.MapFS{
				"opt/splunk/etc/splunk.version":                             file("VERSION=9.4.7\nBUILD=2a9293b80994\nPRODUCT=splunk\n"),
				"opt/splunk/splunk-9.4.7-2a9293b80994-linux-amd64-manifest": file(""),
			},
			want: []types.Application{app("opt/splunk", "enterprise", "9.4.7")},
		},
		{
			name: "manifest alone",
			files: fstest.MapFS{
				"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": file(""),
			},
			want: []types.Application{app("opt/splunkforwarder", "universal-forwarder", "9.4.14")},
		},
		{
			name: "two manifests alone",
			files: fstest.MapFS{
				"opt/splunkforwarder/splunkforwarder-9.4.10-7af2a2e6a5b1-linux-amd64-manifest": file(""),
				"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": file(""),
			},
		},
		{
			name: "forwarder app and version in another directory",
			files: fstest.MapFS{
				"srv/uf/etc/splunk.version": file(versionData),
				"srv/uf/" + ufAppFile:       file("[install]\n"),
			},
			want: []types.Application{app("srv/uf", "universal-forwarder", "9.4.14")},
		},
		{
			name: "directory name",
			files: fstest.MapFS{
				"opt/splunk/etc/splunk.version": file("VERSION=9.2.1\n"),
			},
			want: []types.Application{app("opt/splunk", "enterprise", "9.2.1")},
		},
		{
			name: "forwarder app alone",
			files: fstest.MapFS{
				"opt/splunkforwarder/" + ufAppFile: file("[install]\n"),
			},
		},
		{
			name: "unknown product",
			files: fstest.MapFS{
				"srv/x/etc/splunk.version": file(versionData),
			},
		},
		{
			name: "malformed version",
			files: fstest.MapFS{
				"opt/splunkforwarder/etc/splunk.version": file("VERSION=9.4.14; rm -rf /\n"),
			},
		},
		{
			name: "malformed version with a manifest",
			files: fstest.MapFS{
				"opt/splunkforwarder/etc/splunk.version":                                       file("PRODUCT=splunk\n"),
				"opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest": file(""),
			},
			want: []types.Application{app("opt/splunkforwarder", "universal-forwarder", "9.4.14")},
		},
		{
			name: "two installs",
			files: fstest.MapFS{
				"opt/splunk/etc/splunk.version":          file("VERSION=9.4.7\n"),
				"opt/splunkforwarder/etc/splunk.version": file(versionData),
			},
			want: []types.Application{
				app("opt/splunk", "enterprise", "9.4.7"),
				app("opt/splunkforwarder", "universal-forwarder", "9.4.14"),
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := newSplunkAnalyzer(analyzer.AnalyzerOptions{})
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

func TestSplunkAnalyzer_Required(t *testing.T) {
	for _, tt := range []struct {
		name     string
		filePath string
		info     fileInfo
		want     bool
	}{
		{"version", "opt/splunkforwarder/etc/splunk.version", fileInfo{size: 71, mode: 0o644}, true},
		{"large version", "opt/splunkforwarder/etc/splunk.version", fileInfo{size: maxVersionFileSize + 1, mode: 0o644}, false},
		{"version as a FIFO", "opt/splunkforwarder/etc/splunk.version", fileInfo{mode: fs.ModeNamedPipe | 0o644}, false},
		{"manifest", "opt/splunkforwarder/splunkforwarder-9.4.14-ef36026efe9c-linux-amd64-manifest", fileInfo{size: 1 << 20, mode: 0o444}, true},
		{"forwarder app", "opt/splunkforwarder/" + ufAppFile, fileInfo{size: 200, mode: 0o644}, true},
		{"other app", "opt/splunk/etc/apps/search/default/app.conf", fileInfo{size: 200, mode: 0o644}, false},
		{"version elsewhere", "opt/splunkforwarder/splunk.version", fileInfo{size: 71, mode: 0o644}, false},
		{"manifest look-alike", "opt/app/splunk-tools-manifest", fileInfo{size: 10, mode: 0o644}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := splunkAnalyzer{}
			assert.Equal(t, tt.want, a.Required(tt.filePath, tt.info))
		})
	}
}
