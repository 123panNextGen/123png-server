// Package domain contains the core data types and sentinel errors shared by the
// service, storage and API layers.
package domain

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// Sentinel errors. The API layer maps these to HTTP status codes.
var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("forbidden")
	ErrConflict  = errors.New("conflict")
	ErrDuplicate = errors.New("duplicate")
	ErrInvalid   = errors.New("invalid")
	ErrTooLarge  = errors.New("too large")
)

// File is a logical file entry. Multiple files may reference the same Blob.
type File struct {
	ID          uuid.UUID
	OwnerID     uuid.UUID
	Name        string
	ContentType string
	Size        int64
	Hash        [32]byte
	CreatedAt   time.Time
}

// ETag returns a strong entity tag derived from the content hash.
func (f File) ETag() string { return `"` + blob.HashHex(f.Hash) + `"` }

// Blob is the database metadata for a content-addressed blob.
type Blob struct {
	Hash       [32]byte
	Size       int64
	StoredSize int64
	Codec      blob.Codec
	RefCount   int
	CreatedAt  time.Time
}

// EncodeCursor serialises a keyset pagination position.
func EncodeCursor(createdAt time.Time, id uuid.UUID) string {
	raw := fmt.Sprintf("%d|%s", createdAt.UTC().UnixNano(), id.String())
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeCursor parses a cursor produced by EncodeCursor.
func DecodeCursor(cursor string) (time.Time, uuid.UUID, error) {
	if cursor == "" {
		return time.Time{}, uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	var nanos int64
	if _, err := fmt.Sscanf(parts[0], "%d", &nanos); err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	return time.Unix(0, nanos).UTC(), id, nil
}
