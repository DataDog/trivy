package packaging

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func Test_packagingAnalyzer_Analyze(t *testing.T) {
	tests := []struct {
		name            string
		dir             string
		includeChecksum bool
		want            *analyzer.AnalysisResult
		wantErr         string
	}{
		{
			name:            "egg-info",
			dir:             "testdata/happy-egg",
			includeChecksum: true,
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "distlib-0.3.1.egg-info/PKG-INFO",
						Packages: types.Packages{
							{
								Name:     "distlib",
								Version:  "0.3.1",
								Licenses: []string{"Python license"},
								FilePath: "distlib-0.3.1.egg-info/PKG-INFO",
								Digest:   "sha1:d9d89d8ed3b2b683767c96814c9c5d3e57ef2e1b",
							},
						},
					},
				},
			},
		},
		{
			name: "egg-info license classifiers",
			dir:  "testdata/classifier-license-egg",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "setuptools-51.3.3.egg-info/PKG-INFO",
						Packages: types.Packages{
							{
								Name:     "setuptools",
								Version:  "51.3.3",
								Licenses: []string{"MIT License"},
								FilePath: "setuptools-51.3.3.egg-info/PKG-INFO",
							},
						},
					},
				},
			},
		},
		{
			name: "dist-info license classifiers",
			dir:  "testdata/classifier-license-dist",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "setuptools-51.3.3.dist-info/METADATA",
						Packages: types.Packages{
							{
								Name:     "setuptools",
								Version:  "51.3.3",
								Licenses: []string{"MIT License"},
								FilePath: "setuptools-51.3.3.dist-info/METADATA",
							},
						},
					},
				},
			},
		},
		{
			name: "wheel",
			dir:  "testdata/happy-dist",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "distlib-0.3.1.dist-info/METADATA",
						Packages: types.Packages{
							{
								Name:     "distlib",
								Version:  "0.3.1",
								Licenses: []string{"Python license"},
								FilePath: "distlib-0.3.1.dist-info/METADATA",
							},
						},
					},
				},
			},
		},
		{
			name: "wheel with RECORD",
			dir:  "testdata/record-dist",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "usr/lib/python3/site-packages/foo-1.0.dist-info/METADATA",
						Packages: types.Packages{
							{
								Name:     "foo",
								Version:  "1.0",
								FilePath: "usr/lib/python3/site-packages/foo-1.0.dist-info/METADATA",
								InstalledFiles: []string{
									"/usr/lib/python3/site-packages/foo/__init__.py",
									"/usr/lib/python3/site-packages/foo/a,b.py",
									"/usr/lib/python3/site-packages/foo/__pycache__/__init__.cpython-312.pyc",
									"/usr/lib/python3/site-packages/foo/_speedups.cpython-312-x86_64-linux-gnu.so",
									"/usr/lib/python3/site-packages/foo-1.0.dist-info/METADATA",
									"/usr/lib/python3/site-packages/foo-1.0.dist-info/RECORD",
									"/usr/bin/foo",
									"/opt/foo/plugin.py",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "license file in dist.info",
			dir:  "testdata/license-file-dist",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.PythonPkg,
						FilePath: "typing_extensions-4.4.0.dist-info/METADATA",
						Packages: []types.Package{
							{
								Name:     "typing_extensions",
								Version:  "4.4.0",
								FilePath: "typing_extensions-4.4.0.dist-info/METADATA",
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			a, err := newPackagingAnalyzer(analyzer.AnalyzerOptions{PackageFiles: true})
			require.NoError(t, err)
			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{
				FS: os.DirFS(tt.dir),
				Options: analyzer.AnalysisOptions{
					FileChecksum: tt.includeChecksum,
				},
			})

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

}

func Test_packagingAnalyzer_Required(t *testing.T) {
	tests := []struct {
		name       string
		filePath   string
		wheelFiles bool
		want       bool
	}{
		{
			name:     "egg",
			filePath: "python2.7/site-packages/cssutils-1.0-py2.7.egg/EGG-INFO/PKG-INFO",
			want:     true,
		},
		{
			name:     "egg-info/METADATA",
			filePath: "Amazon/AWSCLIV2/cryptography-3.3.2-py3.8.egg-info/METADATA",
			want:     true,
		},
		{
			name:     "egg-info",
			filePath: "python3.8/site-packages/wrapt-1.12.1.egg-info",
			want:     true,
		},
		{
			name:     "egg-info PKG-INFO",
			filePath: "python3.8/site-packages/wrapt-1.12.1.egg-info/PKG-INFO",
			want:     true,
		},
		{
			name:     "wheel",
			filePath: "python3.8/site-packages/wrapt-1.12.1.dist-info/METADATA",
			want:     true,
		},
		{
			name:       "wheel RECORD",
			filePath:   "python3.8/site-packages/wrapt-1.12.1.dist-info/RECORD",
			wheelFiles: true,
			want:       true,
		},
		{
			name:     "wheel RECORD without PackageFiles",
			filePath: "python3.8/site-packages/wrapt-1.12.1.dist-info/RECORD",
			want:     false,
		},
		{
			name:     "wheel WHEEL",
			filePath: "python3.8/site-packages/wrapt-1.12.1.dist-info/WHEEL",
			want:     false,
		},
		{
			name:     "wheel license",
			filePath: "python3.8/site-packages/wrapt-1.12.1.dist-info/LICENSE",
			want:     false,
		},
		{
			name:     "wheel license in licenses dir",
			filePath: "python3.8/site-packages/wrapt-1.12.1.dist-info/licenses/LICENSE",
			want:     false,
		},
		{
			name:     "sad",
			filePath: "random/PKG-INFO",
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := packagingAnalyzer{wheelFiles: tt.wheelFiles}
			got := a.Required(tt.filePath, nil)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Test_packagingAnalyzer_wheelFiles checks that a wheel lists the files of its
// RECORD only with the PackageFiles option.
func Test_packagingAnalyzer_wheelFiles(t *testing.T) {
	for _, packageFiles := range []bool{false, true} {
		t.Run(fmt.Sprintf("PackageFiles=%v", packageFiles), func(t *testing.T) {
			a, err := newPackagingAnalyzer(analyzer.AnalyzerOptions{PackageFiles: packageFiles})
			require.NoError(t, err)
			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{
				FS: os.DirFS("testdata/record-dist"),
			})
			require.NoError(t, err)
			require.Len(t, got.Applications, 1)
			require.Len(t, got.Applications[0].Packages, 1)
			assert.Equal(t, packageFiles, len(got.Applications[0].Packages[0].InstalledFiles) > 0)
		})
	}
}
