package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestGenerateToken(t *testing.T) {
	t.Parallel()
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		token, hash, prefix, err := GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken: %v", err)
		}
		if !strings.HasPrefix(token, TokenPrefix) {
			t.Fatalf("token %q lacks prefix", token)
		}
		if !ValidTokenShape(token) {
			t.Fatalf("token %q has invalid shape", token)
		}
		if hash != HashToken(token) {
			t.Fatal("hash does not match HashToken")
		}
		if !strings.HasPrefix(token, prefix) || len(prefix) != len(TokenPrefix)+8 {
			t.Fatalf("prefix %q invalid", prefix)
		}
		if seen[token] {
			t.Fatal("duplicate token generated")
		}
		seen[token] = true
	}
}

func TestValidTokenShape(t *testing.T) {
	t.Parallel()
	_, _, _, _ = GenerateToken()
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{"empty", "", false},
		{"wrong prefix", "abc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
		{"too short", "pnk_short", false},
		{"invalid base64", "pnk_!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", false},
	}
	for _, tc := range tests {
		if got := ValidTokenShape(tc.token); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseScopes(t *testing.T) {
	t.Parallel()
	got, err := ParseScopes("read, write,READ")
	if err != nil {
		t.Fatalf("ParseScopes: %v", err)
	}
	if len(got) != 2 || got[0] != ScopeRead || got[1] != ScopeWrite {
		t.Fatalf("scopes = %v", got)
	}
	if _, err := ParseScopes(""); err == nil {
		t.Fatal("expected error for empty scopes")
	}
	if _, err := ParseScopes("read,root"); err == nil {
		t.Fatal("expected error for unknown scope")
	}
}

func TestPrincipalHas(t *testing.T) {
	t.Parallel()
	p := Principal{Scopes: map[Scope]bool{ScopeRead: true}}
	if !p.Has(ScopeRead) || p.Has(ScopeWrite) || p.Has(ScopeAdmin) {
		t.Fatal("unexpected scope evaluation")
	}
	admin := Principal{Scopes: map[Scope]bool{ScopeAdmin: true}}
	if !admin.Has(ScopeWrite) || !admin.Has(ScopeRead) || !admin.Has(ScopeAdmin) {
		t.Fatal("admin should imply all scopes")
	}
}

func TestBearerToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		auth, key, want string
		ok              bool
	}{
		{"Bearer abc", "", "abc", true},
		{"bearer abc", "", "abc", true},
		{"", "xyz", "xyz", true},
		{"Basic abc", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range tests {
		got, ok := BearerToken(tc.auth, tc.key)
		if got != tc.want || ok != tc.ok {
			t.Errorf("BearerToken(%q,%q) = (%q,%v), want (%q,%v)", tc.auth, tc.key, got, ok, tc.want, tc.ok)
		}
	}
}

type fakeStore struct {
	mu    sync.Mutex
	keys  map[[32]byte]Key
	calls int
	err   error
}

func (f *fakeStore) FindAPIKey(_ context.Context, hash [32]byte) (Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return Key{}, f.err
	}
	k, ok := f.keys[hash]
	if !ok {
		return Key{}, ErrKeyNotFound
	}
	return k, nil
}

func TestCachedStore(t *testing.T) {
	t.Parallel()
	h := HashToken("pnk_test")
	key := Key{ID: uuid.New(), Name: "test", Hash: h, Scopes: []Scope{ScopeRead}}
	inner := &fakeStore{keys: map[[32]byte]Key{h: key}}
	cached := NewCachedStore(inner, time.Minute, time.Minute)
	now := time.Now()
	cached.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		got, err := cached.FindAPIKey(context.Background(), h)
		if err != nil || got.ID != key.ID {
			t.Fatalf("lookup %d: %+v %v", i, got, err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("inner calls = %d, want 1", inner.calls)
	}

	// Cache expiry triggers a refresh.
	now = now.Add(2 * time.Minute)
	if _, err := cached.FindAPIKey(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 2 {
		t.Fatalf("inner calls = %d, want 2", inner.calls)
	}

	// Negative results are cached too.
	missing := HashToken("pnk_missing")
	for i := 0; i < 2; i++ {
		if _, err := cached.FindAPIKey(context.Background(), missing); !errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("expected ErrKeyNotFound, got %v", err)
		}
	}
	if inner.calls != 3 {
		t.Fatalf("inner calls = %d, want 3", inner.calls)
	}
}

func TestCachedStoreDoesNotCacheTransientErrors(t *testing.T) {
	t.Parallel()
	h := HashToken("pnk_any")
	inner := &fakeStore{keys: map[[32]byte]Key{}, err: errors.New("db down")}
	cached := NewCachedStore(inner, time.Minute, time.Minute)
	for i := 0; i < 2; i++ {
		if _, err := cached.FindAPIKey(context.Background(), h); err == nil {
			t.Fatal("expected error")
		}
	}
	if inner.calls != 2 {
		t.Fatalf("transient errors must not be cached, calls=%d", inner.calls)
	}
}

func TestCachedStoreDisabled(t *testing.T) {
	t.Parallel()
	h := HashToken("pnk_any")
	inner := &fakeStore{keys: map[[32]byte]Key{h: {ID: uuid.New(), Hash: h}}}
	cached := NewCachedStore(inner, 0, 0)
	for i := 0; i < 3; i++ {
		if _, err := cached.FindAPIKey(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	}
	if inner.calls != 3 {
		t.Fatalf("calls = %d, want 3", inner.calls)
	}
}
