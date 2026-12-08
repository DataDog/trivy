package walker

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCachedFile_Open(t *testing.T) {
	tests := []struct {
		name    string
		size    int64
		content string
		want    string
		wantErr string
	}{
		{
			name:    "size matches the content",
			size:    5,
			content: "hello",
			want:    "hello",
		},
		{
			name:    "empty file",
			size:    0,
			content: "",
			want:    "",
		},
		{
			name:    "reader ends before the declared size",
			size:    10,
			content: "hello",
			wantErr: "unable to read the file",
		},
		{
			name:    "large file is copied to a temp file",
			size:    defaultSizeThreshold,
			content: "hello",
			want:    "hello",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cf := newCachedFile(tt.size, strings.NewReader(tt.content))
			t.Cleanup(func() {
				_ = cf.Clean()
			})

			r, err := cf.Open()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			defer r.Close()

			got, err := io.ReadAll(r)
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(got))
		})
	}
}

// TestCachedFile_OpenClosesTempFile checks that the temporary file of a large
// file stays open only through the readers that Open returns.
func TestCachedFile_OpenClosesTempFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads the descriptors of the process in /proc/self/fd")
	}
	cf := newCachedFile(defaultSizeThreshold, strings.NewReader("hello"))
	t.Cleanup(func() {
		_ = cf.Clean()
	})

	r, err := cf.Open()
	require.NoError(t, err)
	assert.Equal(t, 1, openCount(t, cf.filePath))
	require.NoError(t, r.Close())
	assert.Zero(t, openCount(t, cf.filePath))
}

// openCount returns the number of descriptors of the process open on name.
func openCount(t *testing.T, name string) int {
	t.Helper()
	name, err := filepath.EvalSymlinks(name)
	require.NoError(t, err)
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	n := 0
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == name {
			n++
		}
	}
	return n
}

func TestCachedFile_CleanFailedCopy(t *testing.T) {
	cf := newCachedFile(defaultSizeThreshold, iotest.ErrReader(errors.New("read error")))
	_, err := cf.Open()
	require.ErrorContains(t, err, "failed to copy")
	require.NotEmpty(t, cf.filePath)
	require.NoError(t, cf.Clean())
	assert.NoFileExists(t, cf.filePath)
}
