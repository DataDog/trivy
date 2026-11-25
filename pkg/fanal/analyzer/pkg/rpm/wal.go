package rpm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"golang.org/x/xerrors"

	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

// maxCopies bounds the copies of an rpm database that changes while it is
// copied.
const maxCopies = 3

// testHookCopied runs after each copy of an rpm database, for tests.
var testHookCopied = func() {}

// copyDatabase copies the rpm database name in fsys into a new directory, and
// returns the directory and the copy. go-rpmdb opens a SQLite database
// immutable, which skips its write-ahead log, so the copy has the
// transactions the log commits folded in.
func copyDatabase(fsys fs.FS, name string) (dir, db string, err error) {
	if _, err := fs.Stat(fsys, name); err != nil {
		return "", "", err
	}
	dir, err = xos.MkdirTemp("", "rpmdb-")
	if err != nil {
		return "", "", xerrors.Errorf("failed to create a temp dir: %w", err)
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()

	// The log goes in apart from the copy, so that SQLite never reads it
	// again as the log of the folded copy.
	db = filepath.Join(dir, "Packages")
	walCopy := filepath.Join(dir, "wal")
	wal := name + walSuffix
	for range maxCopies {
		before := [2]fileState{statFile(fsys, name), statFile(fsys, wal)}
		logged := true
		if err := copyFile(fsys, wal, walCopy); errors.Is(err, fs.ErrNotExist) {
			logged = false
		} else if err != nil {
			return "", "", err
		}
		if err := copyFile(fsys, name, db); err != nil {
			return "", "", err
		}
		testHookCopied()

		// A checkpoint between the two copies would mix their states.
		if [2]fileState{statFile(fsys, name), statFile(fsys, wal)} != before {
			continue
		}
		if logged {
			if err := foldWAL(db, walCopy); err != nil {
				return "", "", xerrors.Errorf("failed to fold the write-ahead log of %s: %w", name, err)
			}
		}
		return dir, db, nil
	}
	return "", "", xerrors.Errorf("rpm database %s kept changing while copied", name)
}

// fileState is the size and modification time of a file, which a write to the
// file changes, zero for a missing file.
type fileState struct {
	size  int64
	mtime int64
}

func statFile(fsys fs.FS, name string) fileState {
	info, err := fs.Stat(fsys, name)
	if err != nil {
		return fileState{}
	}
	return fileState{info.Size(), info.ModTime().UnixNano()}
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
