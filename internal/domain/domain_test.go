package domain

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Nanosecond)
	id := uuid.New()
	cursor := EncodeCursor(now, id)
	gotTime, gotID, err := DecodeCursor(cursor)
	if err != nil {
		t.Fatalf("DecodeCursor: %v", err)
	}
	if !gotTime.Equal(now) || gotID != id {
		t.Fatalf("round trip mismatch: %v %v != %v %v", gotTime, gotID, now, id)
	}
}

func TestDecodeCursorEmptyAndInvalid(t *testing.T) {
	t.Parallel()
	tm, id, err := DecodeCursor("")
	if err != nil || !tm.IsZero() || id != uuid.Nil {
		t.Fatalf("empty cursor = %v %v %v", tm, id, err)
	}
	for _, bad := range []string{"!!!!", "bm90LWEtY3Vyc29y", "MTAwfG5vdC1hLXV1aWQ"} {
		if _, _, err := DecodeCursor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecodeCursor(%q) error = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestETag(t *testing.T) {
	t.Parallel()
	f := File{Hash: [32]byte{0xab}}
	if got := f.ETag(); got != `"ab00000000000000000000000000000000000000000000000000000000000000"` {
		t.Fatalf("ETag = %s", got)
	}
}

func TestParseFileState(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]FileState{"": StateActive, "active": StateActive, "DELETED": StateDeleted, "all": StateAll} {
		got, err := ParseFileState(in)
		if err != nil || got != want {
			t.Errorf("ParseFileState(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseFileState("bogus"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}
