package rpm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"testing/fstest"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

type mockRPMDB struct {
	packages []*rpmdb.PackageInfo
	err      error
}

func (m *mockRPMDB) ListPackages() ([]*rpmdb.PackageInfo, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.packages, nil
}

func Test_rpmPkgAnalyzer_PostAnalyze(t *testing.T) {
	valid, err := os.ReadFile("testdata/valid")
	require.NoError(t, err)
	tests := []struct {
		name     string
		fsys     fstest.MapFS
		patterns analyzer.FilePatterns
		want     []string // the databases the packages come from
	}{
		{
			name: "valid",
			fsys: fstest.MapFS{"var/lib/rpm/Packages": {Data: valid}},
			want: []string{"var/lib/rpm/Packages"},
		},
		{
			name: "broken",
			fsys: fstest.MapFS{"var/lib/rpm/Packages": {Data: []byte("broken")}},
		},
		{
			name: "broken next to valid",
			fsys: fstest.MapFS{
				"usr/lib/sysimage/rpm/Packages": {Data: valid},
				"var/lib/rpm/Packages":          {Data: []byte("broken")},
			},
			want: []string{"usr/lib/sysimage/rpm/Packages"},
		},
		{
			name: "none",
			fsys: fstest.MapFS{},
		},
		{
			name: "matched by a file pattern",
			fsys: fstest.MapFS{
				"var/lib/rpm/Packages": {Data: valid},
				"custom/rpm/Packages":  {Data: valid},
			},
			patterns: analyzer.FilePatterns{regexp.MustCompile(`custom/rpm/Packages`)},
			want:     []string{"var/lib/rpm/Packages", "custom/rpm/Packages"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := rpmPkgAnalyzer{}
			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{FS: tt.fsys, FilePatterns: tt.patterns})
			require.NoError(t, err)
			var from []string
			for _, info := range got.PackageInfos {
				assert.NotEmpty(t, info.Packages)
				from = append(from, info.FilePath)
			}
			assert.Equal(t, tt.want, from)
		})
	}
}

func Test_splitFileName(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		wantName string
		wantVer  string
		wantRel  string
		wantErr  bool
	}{
		{
			name:     "valid name",
			filename: "glibc-2.17-307.el7.1.src.rpm",
			wantName: "glibc",
			wantVer:  "2.17",
			wantRel:  "307.el7.1",
			wantErr:  false,
		},
		{
			name:     "invalid name",
			filename: "elasticsearch-5.6.16-1-src.rpm",
			wantName: "",
			wantVer:  "",
			wantRel:  "",
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotName, gotVer, gotRel, err := splitFileName(tt.filename)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantName, gotName)
			assert.Equal(t, tt.wantVer, gotVer)
			assert.Equal(t, tt.wantRel, gotRel)
		})
	}
}

func Test_rpmPkgAnalyzer_listPkgs(t *testing.T) {
	type mock struct {
		packages []*rpmdb.PackageInfo
		err      error
	}
	tests := []struct {
		name      string
		mock      mock
		wantPkgs  types.Packages
		wantFiles []string
		wantErr   string
	}{
		{
			name: "normal",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "glibc",
						Version:   "2.17",
						Release:   "307.el7.1",
						Arch:      "x86_64",
						SourceRpm: "glibc-2.17-317.el7.src.rpm",
						DirNames: []string{
							"/etc",
							"/lib64",
						},
						DirIndexes: []int32{
							0,
							0,
							1,
						},
						BaseNames: []string{
							"ld.so.conf",
							"rpc",
							"libm-2.27.so",
						},
						Vendor: "Red Hat",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "glibc@2.17-307.el7.1.x86_64",
					Name:       "glibc",
					Version:    "2.17",
					Release:    "307.el7.1",
					Arch:       "x86_64",
					SrcName:    "glibc",
					SrcVersion: "2.17",
					SrcRelease: "317.el7",
					Maintainer: "Red Hat",
					Repository: types.PackageRepository{Class: types.RepositoryClassOfficial},
					InstalledFiles: []string{
						"/etc/ld.so.conf",
						"/etc/rpc",
						"/lib64/libm-2.27.so",
					},
				},
			},
			wantFiles: []string{
				"/etc/ld.so.conf",
				"/etc/rpc",
				"/lib64/libm-2.27.so",
			},
		},
		{
			name: "Amazon official package without `Vendor` field",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "curl-minimal",
						Version:   "8.3.0",
						Release:   "1.amzn2023.0.2",
						Arch:      "aarch64",
						SourceRpm: "curl-8.3.0-1.amzn2023.0.2.src.rpm",
						DirNames: []string{
							"/usr/bin/",
							"/usr/lib/",
							"/usr/lib/.build-id/",
							"/usr/lib/.build-id/aa/",
							"/usr/share/man/man1/",
						},
						DirIndexes: []int32{
							0,
							1,
							2,
							3,
							4,
						},
						BaseNames: []string{
							"curl",
							".build-id",
							"aa",
							"d987ea9bc1c73706d12c7a143ee792117851ff",
							"curl.1.gz",
						},
						Vendor: "",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "curl-minimal@8.3.0-1.amzn2023.0.2.aarch64",
					Name:       "curl-minimal",
					Version:    "8.3.0",
					Release:    "1.amzn2023.0.2",
					Arch:       "aarch64",
					SrcName:    "curl",
					SrcVersion: "8.3.0",
					SrcRelease: "1.amzn2023.0.2",
					Repository: types.PackageRepository{Class: types.RepositoryClassOfficial},
					InstalledFiles: []string{
						"/usr/bin/curl",
						"/usr/lib/.build-id",
						"/usr/lib/.build-id/aa",
						"/usr/lib/.build-id/aa/d987ea9bc1c73706d12c7a143ee792117851ff",
						"/usr/share/man/man1/curl.1.gz",
					},
				},
			},
			wantFiles: []string{
				"/usr/bin/curl",
				"/usr/lib/.build-id",
				"/usr/lib/.build-id/aa",
				"/usr/lib/.build-id/aa/d987ea9bc1c73706d12c7a143ee792117851ff",
				"/usr/share/man/man1/curl.1.gz",
			},
		},
		{
			name: "third-party package",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:       "datadog-agent",
						Version:    "7.86.0",
						Release:    "1",
						Arch:       "x86_64",
						SourceRpm:  "datadog-agent-7.86.0-1.src.rpm",
						DirNames:   []string{"/opt/datadog-agent/bin/agent/"},
						DirIndexes: []int32{0},
						BaseNames:  []string{"agent"},
						Vendor:     "Datadog <package@datadoghq.com>",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:             "datadog-agent@7.86.0-1.x86_64",
					Name:           "datadog-agent",
					Version:        "7.86.0",
					Release:        "1",
					Arch:           "x86_64",
					SrcName:        "datadog-agent",
					SrcVersion:     "7.86.0",
					SrcRelease:     "1",
					Maintainer:     "Datadog <package@datadoghq.com>",
					Repository:     types.PackageRepository{Class: types.RepositoryClassThirdParty},
					InstalledFiles: []string{"/opt/datadog-agent/bin/agent/agent"},
				},
			},
		},
		{
			name: "invalid source rpm",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "glibc",
						Version:   "2.17",
						Release:   "307.el7.1",
						Arch:      "x86_64",
						SourceRpm: "invalid",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "glibc@2.17-307.el7.1.x86_64",
					Name:       "glibc",
					Version:    "2.17",
					Release:    "307.el7.1",
					Arch:       "x86_64",
					Repository: types.PackageRepository{Class: types.RepositoryClassThirdParty},
				},
			},
		},
		{
			name: "third-party package with invalid file tags",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:       "vendor-tool",
						Version:    "1.0",
						Release:    "1",
						Arch:       "x86_64",
						DirNames:   []string{"/opt/vendor"},
						DirIndexes: []int32{0, 0},
						BaseNames:  []string{"tool"},
						Vendor:     "Vendor Inc.",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "vendor-tool@1.0-1.x86_64",
					Name:       "vendor-tool",
					Version:    "1.0",
					Release:    "1",
					Arch:       "x86_64",
					Maintainer: "Vendor Inc.",
					Repository: types.PackageRepository{Class: types.RepositoryClassThirdParty},
				},
			},
		},
		{
			name: "vendor package with invalid file tags",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:       "glibc",
						Version:    "2.17",
						Release:    "307.el7.1",
						Arch:       "x86_64",
						DirNames:   []string{"/lib64"},
						DirIndexes: []int32{0, 0},
						BaseNames:  []string{"libm-2.27.so"},
						Vendor:     "Red Hat",
					},
				},
			},
			wantErr: "unable to get installed files",
		},
		{
			name: "sad path",
			mock: mock{
				err: errors.New("unexpected error"),
			},
			wantErr: "unexpected error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &mockRPMDB{
				packages: tt.mock.packages,
				err:      tt.mock.err,
			}

			a := newRPMPkgAnalyzer()
			a.thirdPartyFiles = true
			gotPkgs, gotFiles, err := a.listPkgs(t.Context(), m)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.wantPkgs, gotPkgs)
			assert.Equal(t, tt.wantFiles, gotFiles)
		})
	}
}

func Test_rpmPkgAnalyzer_Required(t *testing.T) {
	tests := []struct {
		filePath string
		want     bool
	}{
		{filePath: "var/lib/rpm/Packages", want: true},
		{filePath: "usr/lib/sysimage/rpm/Packages.db", want: true},
		{filePath: "var/lib/rpm/rpmdb.sqlite", want: true},
		// rpm-ostree systems keep the database under usr/share/rpm, in any
		// of the three formats.
		{filePath: "usr/share/rpm/Packages", want: true},
		{filePath: "usr/share/rpm/Packages.db", want: true},
		{filePath: "usr/share/rpm/rpmdb.sqlite", want: true},
		{filePath: "usr/share/rpm/macros", want: false},
		// The write-ahead log of each SQLite database, which holds the
		// transactions rpm commits until a checkpoint.
		{filePath: "usr/lib/sysimage/rpm/rpmdb.sqlite-wal", want: true},
		{filePath: "var/lib/rpm/rpmdb.sqlite-wal", want: true},
		{filePath: "usr/share/rpm/rpmdb.sqlite-wal", want: true},
		{filePath: "var/lib/rpm/Packages-wal", want: false},
		{filePath: "var/lib/rpm/rpmdb.sqlite-shm", want: false},
	}
	a := rpmPkgAnalyzer{}
	for _, tt := range tests {
		t.Run(tt.filePath, func(t *testing.T) {
			assert.Equal(t, tt.want, a.Required(tt.filePath, nil))
		})
	}
	assert.Equal(t, lo.Uniq(a.StaticPaths()), a.StaticPaths(), "static paths listed twice")
}

// Test_rpmPkgAnalyzer_thirdPartyFiles checks that a third-party package lists
// its installed files only with the PackageFiles option, and a vendor package in
// both cases. The files of the vendor package alone go into
// SystemInstalledFiles.
func Test_rpmPkgAnalyzer_thirdPartyFiles(t *testing.T) {
	m := &mockRPMDB{packages: []*rpmdb.PackageInfo{
		{
			Name:       "glibc",
			Version:    "2.17",
			Release:    "307.el7.1",
			Arch:       "x86_64",
			SourceRpm:  "glibc-2.17-307.el7.1.src.rpm",
			DirNames:   []string{"/lib64/"},
			DirIndexes: []int32{0},
			BaseNames:  []string{"libm-2.27.so"},
			Vendor:     "Red Hat",
		},
		{
			Name:       "datadog-agent",
			Version:    "7.86.0",
			Release:    "1",
			Arch:       "x86_64",
			SourceRpm:  "datadog-agent-7.86.0-1.src.rpm",
			DirNames:   []string{"/opt/datadog-agent/bin/agent/"},
			DirIndexes: []int32{0},
			BaseNames:  []string{"agent"},
			Vendor:     "Datadog <package@datadoghq.com>",
		},
	}}
	for _, packageFiles := range []bool{false, true} {
		t.Run(fmt.Sprintf("PackageFiles=%v", packageFiles), func(t *testing.T) {
			pa, err := newRPMPostAnalyzer(analyzer.AnalyzerOptions{PackageFiles: packageFiles})
			require.NoError(t, err)
			pkgs, files, err := pa.(*rpmPkgAnalyzer).listPkgs(t.Context(), m)
			require.NoError(t, err)
			require.Len(t, pkgs, 2)
			assert.Equal(t, []string{"/lib64/libm-2.27.so"}, pkgs[0].InstalledFiles)
			assert.Equal(t, packageFiles, len(pkgs[1].InstalledFiles) > 0)
			assert.Equal(t, []string{"/lib64/libm-2.27.so"}, files)
		})
	}
}

// Test_rpmPkgAnalyzer_registeredPackageFiles checks that the rpm analyzer the
// registry builds takes the PackageFiles option.
func Test_rpmPkgAnalyzer_registeredPackageFiles(t *testing.T) {
	db, err := filepath.Abs("testdata/valid")
	require.NoError(t, err)
	vendors := osVendors
	osVendors = nil // the CentOS packages of testdata/valid count as third-party
	t.Cleanup(func() { osVendors = vendors })
	for _, packageFiles := range []bool{false, true} {
		t.Run(fmt.Sprintf("PackageFiles=%v", packageFiles), func(t *testing.T) {
			ag, err := analyzer.NewAnalyzerGroup(analyzer.AnalyzerOptions{PackageFiles: packageFiles})
			require.NoError(t, err)
			cfs, err := analyzer.NewCompositeFS()
			require.NoError(t, err)
			t.Cleanup(func() { cfs.Cleanup() })
			require.NoError(t, cfs.CreateLink([]analyzer.Type{analyzer.TypeRpm}, "", "var/lib/rpm/Packages", db))
			result := analyzer.NewAnalysisResult()
			require.NoError(t, ag.PostAnalyze(t.Context(), cfs, result, analyzer.AnalysisOptions{}))
			require.NotEmpty(t, result.PackageInfos)
			listed := false
			for _, info := range result.PackageInfos {
				for _, pkg := range info.Packages {
					listed = listed || len(pkg.InstalledFiles) > 0
				}
			}
			assert.Equal(t, packageFiles, listed)
		})
	}
}
