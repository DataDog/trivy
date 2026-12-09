package rpm

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

// TestCopyDatabaseFoldsWAL checks that the copy of a SQLite rpm database holds
// the transactions its write-ahead log commits, up to the first invalid frame.
func TestCopyDatabaseFoldsWAL(t *testing.T) {
	const pageSize = 4096
	inserts := []string{
		"INSERT INTO Packages (blob) VALUES (x'02')",
		"INSERT INTO Packages (blob) VALUES (x'03')",
	}
	for _, tc := range []struct {
		name   string
		commit []string // transactions the log keeps
		damage func(wal []byte) []byte
		rows   int
	}{
		{name: "intact", commit: inserts, rows: 4},
		{
			name:   "torn last transaction",
			commit: []string{inserts[0], "INSERT INTO Packages (blob) VALUES (zeroblob(65536))"},
			damage: func(wal []byte) []byte { return wal[:len(wal)-1] },
			rows:   3,
		},
		{
			name:   "corrupt last frame",
			commit: inserts,
			damage: func(wal []byte) []byte { wal[len(wal)-1] ^= 1; return wal },
			rows:   3,
		},
		{
			name:   "last frame from an earlier log",
			commit: inserts,
			damage: func(wal []byte) []byte { wal[len(wal)-pageSize-16] ^= 1; return wal },
			rows:   3,
		},
		{
			name:   "corrupt header",
			commit: inserts,
			damage: func(wal []byte) []byte { wal[24] ^= 1; return wal },
			rows:   2,
		},
		{
			name: "grown then shrunk",
			commit: []string{
				"INSERT INTO Packages (blob) VALUES (zeroblob(65536))",
				"DELETE FROM Packages WHERE length(blob) > 1",
			},
			rows: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "var/lib/rpm/rpmdb.sqlite")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))

			writer, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			_, err = writer.Exec(`PRAGMA page_size=4096;
				PRAGMA auto_vacuum=FULL;
				PRAGMA journal_mode=WAL;
				PRAGMA wal_autocheckpoint=0;
				CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB);
				INSERT INTO Packages (blob) VALUES (x'01'), (zeroblob(65536));
				PRAGMA wal_checkpoint(TRUNCATE);`)
			require.NoError(t, err)

			// A reader keeps the writer from folding the log in when it closes.
			reader, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			conn, err := reader.Conn(t.Context())
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close(); reader.Close() })
			var n int
			require.NoError(t, conn.QueryRowContext(t.Context(), "SELECT count(*) FROM Packages").Scan(&n))

			for _, stmt := range tc.commit {
				_, err = writer.Exec(stmt)
				require.NoError(t, err)
			}
			require.NoError(t, writer.Close())
			if tc.damage != nil {
				wal, err := os.ReadFile(path + walSuffix)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(path+walSuffix, tc.damage(wal), 0o644))
			}

			tempDir, db, err := copyDatabase(t.Context(), os.DirFS(dir), "var/lib/rpm/rpmdb.sqlite")
			require.NoError(t, err)
			defer os.RemoveAll(tempDir)

			// go-rpmdb opens the copy this way.
			copied, err := sql.Open("sqlite", "file:"+db+"?mode=ro&immutable=1")
			require.NoError(t, err)
			defer copied.Close()
			var check string
			require.NoError(t, copied.QueryRow("PRAGMA integrity_check").Scan(&check))
			assert.Equal(t, "ok", check)
			require.NoError(t, copied.QueryRow("SELECT count(*) FROM Packages").Scan(&n))
			assert.Equal(t, tc.rows, n, "the copy holds other transactions than the log commits")
			var pages int64
			require.NoError(t, copied.QueryRow("PRAGMA page_count").Scan(&pages))
			info, err := os.Stat(db)
			require.NoError(t, err)
			assert.Equal(t, pages*pageSize, info.Size(), "the copy holds pages past the end of the database")

			_, err = os.Stat(db + walSuffix)
			assert.ErrorIs(t, err, os.ErrNotExist, "the copy has a write-ahead log SQLite would read again")
			_, err = os.Stat(path + walSuffix)
			assert.NoError(t, err, "the copy changed the source database")
		})
	}
}

// TestCopyDatabaseCopiesAgainWhileCheckpointed checks that an rpm database a
// checkpoint writes during its copy is copied again, and listed as its last
// checkpoint left it when written at every copy.
func TestCopyDatabaseCopiesAgainWhileCheckpointed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writes int // writes to the database, one after each copy
		want   string
	}{
		{name: "written once", writes: 1, want: "rpmdb+"},
		{name: "written at every copy", writes: maxCopies, want: "rpmdb++"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "var/lib/rpm/Packages")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte("rpmdb"), 0o644))

			content := "rpmdb"
			writes := 0
			testHookCopied = func() {
				if writes < tc.writes {
					writes++
					content += "+"
					require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
				}
			}
			t.Cleanup(func() { testHookCopied = func() {} })

			tempDir, db, err := copyDatabase(t.Context(), os.DirFS(dir), "var/lib/rpm/Packages")
			require.NoError(t, err)
			defer os.RemoveAll(tempDir)

			got, err := os.ReadFile(db)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got), "the copy holds a state the database left")
		})
	}
}

// TestCopyDatabaseKeepsAGrowingLog checks that a write-ahead log that grows
// during the copy leaves the copy as it is, since the log folds up to its last
// commit.
func TestCopyDatabaseKeepsAGrowingLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "var/lib/rpm/rpmdb.sqlite")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("rpmdb"), 0o644))
	require.NoError(t, os.WriteFile(path+walSuffix, make([]byte, walHeaderSize), 0o644))

	copies := 0
	testHookCopied = func() {
		copies++
		f, err := os.OpenFile(path+walSuffix, os.O_APPEND|os.O_WRONLY, 0)
		require.NoError(t, err)
		_, err = f.Write(make([]byte, walFrameHeaderSize))
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	t.Cleanup(func() { testHookCopied = func() {} })

	tempDir, _, err := copyDatabase(t.Context(), os.DirFS(dir), "var/lib/rpm/rpmdb.sqlite")
	require.NoError(t, err)
	defer os.RemoveAll(tempDir)
	assert.Equal(t, 1, copies, "a growing log made the database copy again")
}

// TestCopyDatabaseRemovesFailedCopy checks that a copy that fails leaves no
// directory behind.
func TestCopyDatabaseRemovesFailedCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "var/lib/rpm/rpmdb.sqlite")
	require.NoError(t, os.MkdirAll(path+walSuffix, 0o755))
	require.NoError(t, os.WriteFile(path, []byte("rpmdb"), 0o644))

	temp, err := xos.MkdirTemp("", "rpmdb-probe-")
	require.NoError(t, err)
	root := filepath.Dir(temp)
	require.NoError(t, os.Remove(temp))
	before, err := filepath.Glob(filepath.Join(root, "rpmdb-*"))
	require.NoError(t, err)

	_, _, err = copyDatabase(t.Context(), os.DirFS(dir), "var/lib/rpm/rpmdb.sqlite")
	require.Error(t, err, "a log that is a directory copied")
	after, err := filepath.Glob(filepath.Join(root, "rpmdb-*"))
	require.NoError(t, err)
	assert.ElementsMatch(t, before, after, "the failed copy left its directory")
}

// TestCopyDatabaseMissing checks that a missing database reports
// os.ErrNotExist, which PostAnalyze skips.
func TestCopyDatabaseMissing(t *testing.T) {
	_, _, err := copyDatabase(t.Context(), os.DirFS(t.TempDir()), "var/lib/rpm/rpmdb.sqlite")
	assert.ErrorIs(t, err, os.ErrNotExist)
}
