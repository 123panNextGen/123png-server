package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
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

type fakeSessionStore struct {
	session domain.Session
	user    domain.User
	err     error
}

func (f *fakeSessionStore) FindSessionByHash(context.Context, [32]byte) (domain.Session, domain.User, error) {
	return f.session, f.user, f.err
}

func TestResolverAPIKey(t *testing.T) {
	t.Parallel()
	userID := uuid.New()
	keyID := uuid.New()
	token, h, _, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	keys := &fakeStore{keys: map[[32]byte]Key{h: {
		ID: keyID, UserID: userID, Username: "alice", IsAdmin: true,
		UserStatus: domain.UserActive, Name: "cli", Hash: h, Scopes: []Scope{ScopeRead},
	}}}
	r := &Resolver{Keys: keys, Sessions: &fakeSessionStore{}}
	p, err2 := r.Authenticate(context.Background(), token)
	if err2 != nil {
		t.Fatalf("Authenticate: %v", err2)
	}
	if p.UserID != userID || p.KeyID != keyID || p.Username != "alice" || !p.IsAdmin || p.AuthMethod != "api_key" {
		t.Fatalf("principal = %+v", p)
	}
	if !p.Has(ScopeRead) || p.Has(ScopeWrite) {
		t.Fatalf("scopes = %+v", p.Scopes)
	}

	// Disabled users are rejected even with a valid key.
	keys.keys[h] = func() Key {
		k := keys.keys[h]
		k.UserStatus = domain.UserDisabled
		return k
	}()
	if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked, got %v", err)
	}

	// Expired keys are rejected; future expiry remains valid.
	k := keys.keys[h]
	k.UserStatus = domain.UserActive
	future := time.Now().Add(time.Hour)
	k.ExpiresAt = &future
	keys.keys[h] = k
	if _, err := r.Authenticate(context.Background(), token); err != nil {
		t.Fatalf("future expiry: %v", err)
	}
	past := time.Now().Add(-time.Second)
	k.ExpiresAt = &past
	keys.keys[h] = k
	if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("expected ErrKeyExpired, got %v", err)
	}
}

func TestResolverSession(t *testing.T) {
	t.Parallel()
	token, hash, _, err := GenerateSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	now := time.Now()
	sessions := &fakeSessionStore{
		session: domain.Session{ID: uuid.New(), UserID: userID, TokenHash: hash, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		user:    domain.User{ID: userID, Username: "bob", Status: domain.UserActive},
	}
	r := &Resolver{Sessions: sessions, Now: func() time.Time { return now }}
	p, err := r.Authenticate(context.Background(), token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.SessionID != sessions.session.ID || p.UserID != userID || p.AuthMethod != "session" {
		t.Fatalf("principal = %+v", p)
	}
	if !p.Has(ScopeRead) || !p.Has(ScopeWrite) || p.Has(ScopeAdmin) {
		t.Fatalf("session scopes = %+v", p.Scopes)
	}

	// Admin sessions imply the admin scope.
	sessions.user.IsAdmin = true
	p, err = r.Authenticate(context.Background(), token)
	if err != nil || !p.Has(ScopeAdmin) {
		t.Fatalf("admin session = %+v, %v", p, err)
	}

	// Expired sessions are rejected.
	sessions.session.ExpiresAt = now.Add(-time.Second)
	if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
	// Revoked sessions are rejected.
	sessions.session.ExpiresAt = now.Add(time.Hour)
	revoked := now
	sessions.session.RevokedAt = &revoked
	if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
	// Disabled users are rejected.
	sessions.session.RevokedAt = nil
	sessions.user.Status = domain.UserDisabled
	if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for disabled user, got %v", err)
	}
}

func TestResolverRejectsUnknownTokens(t *testing.T) {
	t.Parallel()
	r := &Resolver{Keys: &fakeStore{keys: map[[32]byte]Key{}}, Sessions: &fakeSessionStore{}}
	for _, token := range []string{"", "garbage", "pnk_short", "ses_short"} {
		if _, err := r.Authenticate(context.Background(), token); !errors.Is(err, ErrKeyNotFound) {
			t.Errorf("token %q error = %v, want ErrKeyNotFound", token, err)
		}
	}
}
