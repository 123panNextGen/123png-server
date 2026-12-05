// Package blob implements a content-addressed blob store on the local
// filesystem.
//
// Blobs are addressed by the SHA-256 of their plaintext content. Each blob file
// is self-describing: a fixed header records the codec, plaintext size and
// content hash, followed by the (optionally compressed) payload. Writes are
// atomic: data is written to a temporary file, fsynced and renamed into place,
// so a crash never exposes a partially written blob under its final name.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// Codec identifies the payload encoding of a blob.
type Codec uint8

const (
	// CodecRaw stores the payload verbatim.
	CodecRaw Codec = 0
	// CodecZstd stores the payload compressed with Zstandard.
	CodecZstd Codec = 1
)

// String implements fmt.Stringer.
func (c Codec) String() string {
	switch c {
	case CodecRaw:
		return "raw"
	case CodecZstd:
		return "zstd"
	default:
		return fmt.Sprintf("codec(%d)", uint8(c))
	}
}

// Valid reports whether the codec is known to this build.
func (c Codec) Valid() bool {
	return c == CodecRaw || c == CodecZstd
}

// Descriptor describes a stored blob.
type Descriptor struct {
	Hash       [32]byte
	Size       int64
	StoredSize int64
	Codec      Codec
	// ModTime is the blob file modification time. It is used to avoid
	// deleting blobs that are still being registered by a concurrent upload.
	ModTime time.Time
}

// Errors returned by the store.
var (
	// ErrNotFound indicates the requested blob does not exist.
	ErrNotFound = errors.New("blob not found")
	// ErrCorrupt indicates the blob header or payload failed validation.
	ErrCorrupt = errors.New("blob corrupt")
	// ErrInvalid indicates invalid input from the caller.
	ErrInvalid = errors.New("invalid blob input")
)

// HashHex returns the canonical lowercase hex representation of a hash.
func HashHex(h [32]byte) string { return hex.EncodeToString(h[:]) }

// ParseHash decodes a canonical hex SHA-256 hash.
func ParseHash(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, fmt.Errorf("%w: hash must be 64 hex characters", ErrInvalid)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("%w: decode hash: %w", ErrInvalid, err)
	}
	copy(out[:], b)
	return out, nil
}

// Store is the blob storage abstraction. Implementations must be safe for
// concurrent use.
type Store interface {
	// Put stores src (of the given plaintext size) under the expected hash. It
	// returns created=false when the blob already existed. Put verifies the
	// hash of the data it reads and must never leave a partially written blob
	// visible under its final path.
	Put(ctx context.Context, hash [32]byte, src io.ReadSeeker, size int64) (desc Descriptor, created bool, err error)
	// Open returns a reader over the plaintext payload.
	Open(ctx context.Context, hash [32]byte) (io.ReadCloser, Descriptor, error)
	// Stat reads the blob header without exposing the payload.
	Stat(ctx context.Context, hash [32]byte) (Descriptor, error)
	// Delete removes a blob. Deleting an absent blob is not an error.
	Delete(ctx context.Context, hash [32]byte) error
	// Walk iterates over all complete blobs, skipping unreadable files.
	Walk(ctx context.Context, fn func(Descriptor) error) error
	// Scan iterates over all blob files including corrupt ones. fn receives a
	// non-nil err (and a zero Descriptor) when a file cannot be parsed.
	Scan(ctx context.Context, fn func(hash [32]byte, desc Descriptor, err error) error) error
}

// Verify re-reads the plaintext payload of hash and checks it against the
// expected digest.
func Verify(ctx context.Context, store Store, hash [32]byte) error {
	r, desc, err := store.Open(ctx, hash)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	h := sha256.New()
	n, err := copyCtx(ctx, h, r)
	if err != nil {
		return fmt.Errorf("read blob %s: %w", HashHex(hash), err)
	}
	if n != desc.Size {
		return fmt.Errorf("%w: size mismatch for %s: header=%d read=%d", ErrCorrupt, HashHex(hash), desc.Size, n)
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != hash {
		return fmt.Errorf("%w: digest mismatch for %s", ErrCorrupt, HashHex(hash))
	}
	return nil
}

// IsNotFound reports whether err means the blob is absent.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}
