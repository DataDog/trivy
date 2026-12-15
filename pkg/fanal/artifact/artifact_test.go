package artifact

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestOptionAnalyzerOptionsPackageFiles checks that AnalyzerOptions carries the
// PackageFiles option of an artifact.
func TestOptionAnalyzerOptionsPackageFiles(t *testing.T) {
	for _, packageFiles := range []bool{false, true} {
		o := Option{PackageFiles: packageFiles}
		assert.Equal(t, packageFiles, o.AnalyzerOptions().PackageFiles)
	}
}
