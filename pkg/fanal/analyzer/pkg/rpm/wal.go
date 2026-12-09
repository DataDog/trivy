package rpm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/log"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

// maxCopies bounds the copies of an rpm database that checkpoints change while
// it is copied, and copyRetryDelay spaces them.
const (
	maxCopies      = 3
	copyRetryDelay = 100 * time.Millisecond
)

// testHookCopied runs after each copy of an rpm database, for tests.
var testHookCopied = func() {}

// copyDatabase copies the rpm database name in fsys into a new directory, and
// returns the directory and the copy, with the transactions that its
// write-ahead log commits folded in. A reader of the copy never reads the log,
// which stays apart from it, and go-rpmdb from 7e39c901d1c4 on opens a
// database immutable, which skips the log.
func copyDatabase(ctx context.Context, fsys fs.FS, name string) (string, string, error) {
	if _, err := fs.Stat(fsys, name); err != nil {
		return "", "", err
	}
	dir, err := xos.MkdirTemp("", "rpmdb-")
	if err != nil {
		return "", "", xerrors.Errorf("failed to create a temp dir: %w", err)
	}
	db, err := copyFolded(ctx, fsys, name, dir)
	if err != nil {
		os.RemoveAll(dir)
		return "", "", err
	}
	return dir, db, nil
}

// copyFolded copies the rpm database name in fsys and its write-ahead log into
// dir, and folds the log into the copy. It copies again while checkpoints
// change the database between the copies. When they go on, or when the log
// fails to fold, the copy holds the database as its last checkpoint left it.
func copyFolded(ctx context.Context, fsys fs.FS, name, dir string) (string, error) {
	// The log goes in apart from the copy, so that SQLite never reads it
	// again as the log of the folded copy.
	db := filepath.Join(dir, "Packages")
	walCopy := filepath.Join(dir, "wal")
	wal := name + walSuffix
	for attempt := 1; ; attempt++ {
		before := checkpointOf(fsys, name, wal)
		logged := true
		if err := copyFile(fsys, wal, walCopy); errors.Is(err, fs.ErrNotExist) {
			logged = false
		} else if err != nil {
			return "", err
		}
		if err := copyFile(fsys, name, db); err != nil {
			return "", err
		}
		testHookCopied()

		// A checkpoint between the two copies would mix their states. A log
		// that only grew folds up to its last commit.
		if checkpointOf(fsys, name, wal) != before {
			if attempt < maxCopies {
				time.Sleep(time.Duration(attempt) * copyRetryDelay)
				continue
			}
			log.DebugContext(ctx, "The rpm database kept changing while copied, listing its last checkpoint", log.FilePath(name))
			return db, nil
		}
		if !logged {
			return db, nil
		}
		if err := foldWAL(db, walCopy); err != nil {
			log.DebugContext(ctx, "Unable to fold the write-ahead log of the rpm database, listing its last checkpoint",
				log.FilePath(name), log.Err(err))
			// The fold may have written part of its pages.
			if err := copyFile(fsys, name, db); err != nil {
				return "", err
			}
		}
		return db, nil
	}
}

// checkpointState is what a checkpoint of an rpm database changes: the size
// and modification time of the database file, and the salts of its write-ahead
// log, which SQLite draws again as it restarts the log. A missing file gives
// zeros.
type checkpointState struct {
	size, mtime int64
	salts       [8]byte
}

func checkpointOf(fsys fs.FS, name, wal string) checkpointState {
	var c checkpointState
	if info, err := fs.Stat(fsys, name); err == nil {
		c.size, c.mtime = info.Size(), info.ModTime().UnixNano()
	}
	if f, err := fsys.Open(wal); err == nil {
		var hdr [walHeaderSize]byte
		if _, err := io.ReadFull(f, hdr[:]); err == nil {
			copy(c.salts[:], hdr[16:24])
		}
		f.Close()
	}
	return c
}

// copyFile copies the file src in fsys to dst.
func copyFile(fsys fs.FS, src, dst string) error {
	in, err := fsys.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return xerrors.Errorf("failed to create %s: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return xerrors.Errorf("failed to copy %s: %w", src, err)
	}
	return out.Close()
}

// The SQLite write-ahead log format, https://www.sqlite.org/fileformat2.html#walformat.
const (
	walMagic           = 0x377f0682 // the low bit gives the byte order of the checksums
	walVersion         = 3007000
	walHeaderSize      = 32
	walFrameHeaderSize = 24
)

// walIndex locates the pages of the transactions committed to a SQLite
// write-ahead log.
type walIndex struct {
	pageSize int64
	npage    uint32           // database size in pages after the last commit
	frames   map[uint32]int64 // offset in the log of the last version of each page
}

// readWALIndex reads the SQLite write-ahead log r up to its first invalid frame,
// as SQLite recovers a log. A log without a valid commit gives npage 0.
func readWALIndex(r io.ReaderAt) (walIndex, error) {
	be := binary.BigEndian
	hdr := make([]byte, walHeaderSize)
	if n, err := r.ReadAt(hdr, 0); n < len(hdr) {
		if errors.Is(err, io.EOF) {
			return walIndex{}, nil
		}
		return walIndex{}, err
	}
	magic, pageSize := be.Uint32(hdr), be.Uint32(hdr[8:])
	if magic&^1 != walMagic || be.Uint32(hdr[4:]) != walVersion ||
		pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return walIndex{}, nil
	}
	order := binary.ByteOrder(binary.LittleEndian)
	if magic&1 != 0 {
		order = be
	}
	s0, s1 := walChecksum(order, 0, 0, hdr[:24])
	if s0 != be.Uint32(hdr[24:]) || s1 != be.Uint32(hdr[28:]) {
		return walIndex{}, nil
	}

	idx := walIndex{pageSize: int64(pageSize), frames: make(map[uint32]int64)}
	pending := make(map[uint32]int64)
	frame := make([]byte, walFrameHeaderSize+pageSize)
	for off := int64(walHeaderSize); ; off += int64(len(frame)) {
		if n, err := r.ReadAt(frame, off); n < len(frame) {
			if errors.Is(err, io.EOF) {
				break
			}
			return walIndex{}, err
		}
		pgno := be.Uint32(frame)
		if pgno == 0 || !bytes.Equal(frame[8:16], hdr[16:24]) {
			break
		}
		s0, s1 = walChecksum(order, s0, s1, frame[:8])
		s0, s1 = walChecksum(order, s0, s1, frame[walFrameHeaderSize:])
		if s0 != be.Uint32(frame[16:]) || s1 != be.Uint32(frame[20:]) {
			break
		}
		pending[pgno] = off + walFrameHeaderSize
		if npage := be.Uint32(frame[4:]); npage != 0 {
			maps.Copy(idx.frames, pending)
			clear(pending)
			idx.npage = npage
		}
	}
	return idx, nil
}

// walChecksum continues the checksum s0, s1 of a SQLite write-ahead log over b,
// read as 32-bit words in order.
func walChecksum(order binary.ByteOrder, s0, s1 uint32, b []byte) (uint32, uint32) {
	for ; len(b) >= 8; b = b[8:] {
		s0 += order.Uint32(b) + s1
		s1 += order.Uint32(b[4:]) + s0
	}
	return s0, s1
}

// foldWAL writes into the SQLite database file at dbPath the pages of the
// transactions committed to its write-ahead log at walPath, as a checkpoint does.
func foldWAL(dbPath, walPath string) error {
	wal, err := os.Open(walPath)
	if err != nil {
		return err
	}
	defer wal.Close()
	idx, err := readWALIndex(wal)
	if err != nil || idx.npage == 0 {
		return err
	}

	db, err := os.OpenFile(dbPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer db.Close()

	page := make([]byte, idx.pageSize)
	for pgno, off := range idx.frames {
		if _, err := wal.ReadAt(page, off); err != nil {
			return err
		}
		if _, err := db.WriteAt(page, int64(pgno-1)*idx.pageSize); err != nil {
			return err
		}
	}
	if err := db.Truncate(int64(idx.npage) * idx.pageSize); err != nil {
		return err
	}
	return db.Close()
}
