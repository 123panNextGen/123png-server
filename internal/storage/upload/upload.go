// Package upload stores multipart upload chunks on the local filesystem.
//
// Parts are written atomically (temp file + fsync + rename) under
// <root>/tmp/uploads/<session-id>/part-<number>. The package validates ids and
// part numbers before deriving paths, so callers cannot escape the root.
package upload

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

const (
	// MaxPartNumber bounds the number of parts in a single upload.
	MaxPartNumber = 10000
	copyChunk     = 64 << 10
	uploadsDir    = "uploads"
)

// ErrTooLarge indicates a part body exceeded the supplied limit.
var ErrTooLarge = errors.New("upload part too large")

// Part describes a stored chunk.
type Part struct {
	Number int
	Size   int64
	Hash   [32]byte
}

// Store is a filesystem backed multipart staging area.
type Store struct {
	root  string
	fsync bool
}

// New creates the staging area under root (typically the blob storage dir).
func New(root string, fsync bool) (*Store, error) {
	if root == "" {
		return nil, errors.New("upload: root directory is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve upload root: %w", err)
	}
	dir := filepath.Join(abs, "tmp", uploadsDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create upload directory: %w", err)
	}
	return &Store{root: dir, fsync: fsync}, nil
}

// Dir returns the upload staging root.
func (s *Store) Dir() string { return s.root }

func (s *Store) sessionDir(id uuid.UUID) (string, error) {
	if id == uuid.Nil {
		return "", errors.New("upload: session id is nil")
	}
	return filepath.Join(s.root, id.String()), nil
}

func partName(number int) (string, error) {
	if number < 1 || number > MaxPartNumber {
		return "", fmt.Errorf("upload: part number %d out of range", number)
	}
	return fmt.Sprintf("part-%05d", number), nil
}

// PutPart writes a part atomically, hashing the bytes it stores. It reads at
// most limit+1 bytes and returns ErrTooLarge if the body is longer.
func (s *Store) PutPart(ctx context.Context, id uuid.UUID, number int, src io.Reader, limit int64) (Part, error) {
	if limit < 0 {
		return Part{}, fmt.Errorf("upload: invalid part limit %d", limit)
	}
	dir, err := s.sessionDir(id)
	if err != nil {
		return Part{}, err
	}
	name, err := partName(number)
	if err != nil {
		return Part{}, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Part{}, fmt.Errorf("create upload session dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return Part{}, fmt.Errorf("create part temp file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	buf := make([]byte, copyChunk)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return Part{}, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			if written+int64(n) > limit {
				return Part{}, ErrTooLarge
			}
			if _, err := tmp.Write(buf[:n]); err != nil {
				return Part{}, fmt.Errorf("write part: %w", err)
			}
			_, _ = h.Write(buf[:n]) // hash.Hash never returns an error
			written += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return Part{}, fmt.Errorf("read part body: %w", readErr)
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	if s.fsync {
		if err := tmp.Sync(); err != nil {
			return Part{}, fmt.Errorf("fsync part: %w", err)
		}
	}
	if err := tmp.Close(); err != nil {
		return Part{}, fmt.Errorf("close part: %w", err)
	}
	final := filepath.Join(dir, name)
	if err := os.Rename(tmpName, final); err != nil {
		return Part{}, fmt.Errorf("commit part: %w", err)
	}
	committed = true
	if s.fsync {
		if err := syncDir(dir); err != nil {
			return Part{}, err
		}
	}
	return Part{Number: number, Size: written, Hash: sum}, nil
}

// OpenPart opens a stored part for assembly.
func (s *Store) OpenPart(ctx context.Context, id uuid.UUID, number int) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := s.sessionDir(id)
	if err != nil {
		return nil, err
	}
	name, err := partName(number)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("part %d: %w", number, os.ErrNotExist)
		}
		return nil, fmt.Errorf("open part %d: %w", number, err)
	}
	return f, nil
}

// RemovePart deletes a stored part. Absent parts are not an error.
func (s *Store) RemovePart(_ context.Context, id uuid.UUID, number int) error {
	dir, err := s.sessionDir(id)
	if err != nil {
		return err
	}
	name, err := partName(number)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove part: %w", err)
	}
	return nil
}

// RemoveUpload deletes all staged parts for a session.
func (s *Store) RemoveUpload(_ context.Context, id uuid.UUID) error {
	dir, err := s.sessionDir(id)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove upload dir: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir for fsync: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync dir: %w", err)
	}
	return nil
}
