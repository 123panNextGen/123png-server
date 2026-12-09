// Package auth implements API key authentication: token generation, hashing,
// scope checks and a TTL cache for key lookups.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
)

// Scope authorises a class of operations.
type Scope string

// Supported API key scopes. ScopeAdmin implies all other scopes.
const (
	ScopeRead  Scope = "read"
	ScopeWrite Scope = "write"
	ScopeAdmin Scope = "admin"
)

// Valid reports whether s is a known scope.
func (s Scope) Valid() bool {
	switch s {
	case ScopeRead, ScopeWrite, ScopeAdmin:
		return true
	default:
		return false
	}
}

// ParseScopes parses a comma separated scope list and validates it.
func ParseScopes(s string) ([]Scope, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("at least one scope is required")
	}
	seen := make(map[Scope]bool)
	out := make([]Scope, 0, 3)
	for _, part := range strings.Split(s, ",") {
		sc := Scope(strings.ToLower(strings.TrimSpace(part)))
		if !sc.Valid() {
			return nil, fmt.Errorf("unknown scope %q", part)
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out, nil
}

// Principal identifies the caller of a request. API key requests carry KeyID,
// session requests carry SessionID; both carry UserID.
type Principal struct {
	UserID     uuid.UUID
	Username   string
	IsAdmin    bool
	KeyID      uuid.UUID
	SessionID  uuid.UUID
	Name       string
	AuthMethod string // "api_key" or "session"
	Scopes     map[Scope]bool
}

// OwnerID is the user that owns resources created by this principal.
func (p Principal) OwnerID() uuid.UUID { return p.UserID }

// Has reports whether the principal holds the given scope. ScopeAdmin implies
// every other scope.
func (p Principal) Has(s Scope) bool {
	if p.Scopes[ScopeAdmin] {
		return true
	}
	return p.Scopes[s]
}

// Key is an API key record.
type Key struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Username   string
	IsAdmin    bool
	UserStatus domain.UserStatus
	Name       string
	Hash       [32]byte
	Prefix     string
	Scopes     []Scope
	CreatedAt  time.Time
	// ExpiresAt is the optional key deadline; nil means no expiry.
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

// Expired reports whether the key is past its deadline at now.
func (k Key) Expired(now time.Time) bool {
	return k.ExpiresAt != nil && !now.Before(*k.ExpiresAt)
}

// Principal converts a key record into a principal.
func (k Key) Principal() Principal {
	scopes := make(map[Scope]bool, len(k.Scopes))
	for _, s := range k.Scopes {
		scopes[s] = true
	}
	return Principal{
		UserID:     k.UserID,
		Username:   k.Username,
		IsAdmin:    k.IsAdmin,
		KeyID:      k.ID,
		Name:       k.Name,
		AuthMethod: "api_key",
		Scopes:     scopes,
	}
}

// Errors returned by key stores.
var (
	ErrKeyNotFound     = errors.New("api key not found")
	ErrKeyRevoked      = errors.New("api key revoked")
	ErrKeyExpired      = errors.New("api key expired")
	ErrSessionInvalid  = errors.New("session invalid")
	ErrSessionNotFound = errors.New("session not found")
)

// Store looks up API keys by their hash.
type Store interface {
	FindAPIKey(ctx context.Context, hash [32]byte) (Key, error)
}

// SessionStore resolves login sessions and their users.
type SessionStore interface {
	FindSessionByHash(ctx context.Context, hash [32]byte) (domain.Session, domain.User, error)
}

// Authenticator resolves an opaque token to a principal. It accepts both API
// keys and login session tokens.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (Principal, error)
}

// Token prefixes for generated secrets.
const (
	// TokenPrefix is prepended to API keys.
	TokenPrefix = "pnk_"
	// ShareTokenPrefix is prepended to public share tokens.
	ShareTokenPrefix = "shr_"
	// SessionPrefix is prepended to login session tokens.
	SessionPrefix = "ses_"
)

// tokenBytes is the amount of entropy in a token (256 bits).
const tokenBytes = 32

// GenerateToken returns a new API token, its SHA-256 hash and a display prefix.
// The plaintext token is never persisted.
func GenerateToken() (token string, hash [32]byte, prefix string, err error) {
	return GenerateTokenWithPrefix(TokenPrefix)
}

// GenerateShareToken returns a new public share token, its SHA-256 hash and a
// display prefix.
func GenerateShareToken() (token string, hash [32]byte, prefix string, err error) {
	return GenerateTokenWithPrefix(ShareTokenPrefix)
}

// GenerateSessionToken returns a new login session token, its SHA-256 hash and
// a display prefix.
func GenerateSessionToken() (token string, hash [32]byte, prefix string, err error) {
	return GenerateTokenWithPrefix(SessionPrefix)
}

// ValidSessionTokenShape performs a cheap syntactic check on a session token.
func ValidSessionTokenShape(token string) bool {
	return ValidTokenShapeWithPrefix(token, SessionPrefix)
}

// GenerateTokenWithPrefix generates a token with the given prefix.
func GenerateTokenWithPrefix(tokenPrefix string) (token string, hash [32]byte, prefix string, err error) {
	buf := make([]byte, tokenBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", [32]byte{}, "", fmt.Errorf("generate token: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	token = tokenPrefix + secret
	hash = sha256.Sum256([]byte(token))
	prefix = token[:len(tokenPrefix)+8]
	return token, hash, prefix, nil
}

// HashToken derives the lookup hash of a presented token.
func HashToken(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

// ValidTokenShape performs a cheap syntactic check before hitting the store.
func ValidTokenShape(token string) bool {
	return ValidTokenShapeWithPrefix(token, TokenPrefix)
}

// ValidTokenShapeWithPrefix checks a token against an expected prefix.
func ValidTokenShapeWithPrefix(token, prefix string) bool {
	if !strings.HasPrefix(token, prefix) || len(token) != len(prefix)+base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(token[len(prefix):])
	return err == nil
}

// EqualHash compares two key hashes in constant time.
func EqualHash(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// BearerToken extracts a token from an Authorization header or X-API-Key.
func BearerToken(authorization, apiKeyHeader string) (string, bool) {
	if apiKeyHeader != "" {
		return strings.TrimSpace(apiKeyHeader), true
	}
	auth := strings.TrimSpace(authorization)
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:]), true
	}
	return "", false
}

// CachedStore wraps a Store with a bounded TTL cache. Successful lookups are
// cached for ttl, failures for negativeTTL to avoid hammering the database.
type CachedStore struct {
	inner       Store
	ttl         time.Duration
	negativeTTL time.Duration
	now         func() time.Time

	mu    sync.Mutex
	items map[[32]byte]cacheEntry
}

type cacheEntry struct {
	key     Key
	err     error
	expires time.Time
}

// NewCachedStore wraps store. A non-positive ttl disables caching.
func NewCachedStore(store Store, ttl, negativeTTL time.Duration) *CachedStore {
	return &CachedStore{
		inner:       store,
		ttl:         ttl,
		negativeTTL: negativeTTL,
		now:         time.Now,
		items:       make(map[[32]byte]cacheEntry),
	}
}

// FindAPIKey implements Store.
func (c *CachedStore) FindAPIKey(ctx context.Context, hash [32]byte) (Key, error) {
	if c.ttl <= 0 {
		return c.inner.FindAPIKey(ctx, hash)
	}
	now := c.now()
	c.mu.Lock()
	e, ok := c.items[hash]
	c.mu.Unlock()
	if ok && now.Before(e.expires) {
		if e.err != nil {
			return Key{}, e.err
		}
		if e.key.RevokedAt != nil {
			return Key{}, ErrKeyRevoked
		}
		return e.key, nil
	}
	key, err := c.inner.FindAPIKey(ctx, hash)
	ttl := c.ttl
	if err != nil {
		ttl = c.negativeTTL
	}
	if ttl <= 0 {
		return key, err
	}
	// Do not cache transient errors; only definitive answers.
	if err != nil && !errors.Is(err, ErrKeyNotFound) && !errors.Is(err, ErrKeyRevoked) {
		return key, err
	}
	c.mu.Lock()
	c.items[hash] = cacheEntry{key: key, err: err, expires: now.Add(ttl)}
	if len(c.items) > 100000 {
		c.evictLocked(now)
	}
	c.mu.Unlock()
	return key, err
}

// Invalidate drops a cached key (for example after revocation).
func (c *CachedStore) Invalidate(hash [32]byte) {
	c.mu.Lock()
	delete(c.items, hash)
	c.mu.Unlock()
}

// InvalidateAll clears the cache (for example after disabling a user).
func (c *CachedStore) InvalidateAll() {
	c.mu.Lock()
	c.items = make(map[[32]byte]cacheEntry)
	c.mu.Unlock()
}

func (c *CachedStore) evictLocked(now time.Time) {
	for k, e := range c.items {
		if now.After(e.expires) {
			delete(c.items, k)
		}
	}
}
