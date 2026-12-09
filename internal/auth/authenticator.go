package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/123panNextGen/123png-server/internal/domain"
)

// Resolver authenticates API keys and login session tokens.
type Resolver struct {
	Keys     Store
	Sessions SessionStore
	// Now is overridable for tests.
	Now func() time.Time
}

// Authenticate implements Authenticator.
func (r *Resolver) Authenticate(ctx context.Context, token string) (Principal, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	switch {
	case ValidTokenShapeWithPrefix(token, TokenPrefix):
		if r.Keys == nil {
			return Principal{}, ErrKeyNotFound
		}
		key, err := r.Keys.FindAPIKey(ctx, HashToken(token))
		if err != nil {
			return Principal{}, err
		}
		if key.UserStatus != "" && key.UserStatus != domain.UserActive {
			return Principal{}, ErrKeyRevoked
		}
		if key.Expired(now()) {
			return Principal{}, ErrKeyExpired
		}
		return key.Principal(), nil

	case ValidTokenShapeWithPrefix(token, SessionPrefix):
		if r.Sessions == nil {
			return Principal{}, ErrSessionInvalid
		}
		session, user, err := r.Sessions.FindSessionByHash(ctx, HashToken(token))
		if err != nil {
			return Principal{}, err
		}
		if !session.Active(now()) {
			return Principal{}, ErrSessionInvalid
		}
		if user.Status != domain.UserActive {
			return Principal{}, ErrSessionInvalid
		}
		scopes := map[Scope]bool{ScopeRead: true, ScopeWrite: true}
		if user.IsAdmin {
			scopes[ScopeAdmin] = true
		}
		return Principal{
			UserID:     user.ID,
			Username:   user.Username,
			IsAdmin:    user.IsAdmin,
			SessionID:  session.ID,
			Name:       user.Username,
			AuthMethod: "session",
			Scopes:     scopes,
		}, nil

	default:
		return Principal{}, fmt.Errorf("%w: unrecognized token", ErrKeyNotFound)
	}
}
