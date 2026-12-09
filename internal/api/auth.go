package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/httpserver"
)

type principalCtxKey struct{}

// WithPrincipal stores an authenticated principal in ctx.
func WithPrincipal(ctx context.Context, p auth.Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFrom returns the authenticated principal from ctx.
func PrincipalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(auth.Principal)
	return p, ok
}

// require authenticates the request, enforces the scope, applies the per-user
// rate limit and then calls next.
func (s *Server) require(scope auth.Scope, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		if !p.Has(scope) {
			writeError(w, r, http.StatusForbidden, "forbidden", "the credential lacks the required scope")
			return
		}
		next(w, r)
	})
}

// requireAuth authenticates the request without requiring a specific scope.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := auth.BearerToken(r.Header.Get("Authorization"), r.Header.Get("X-API-Key"))
		if !ok {
			s.unauthorized(w, r)
			return
		}
		p, err := s.auth.Authenticate(r.Context(), token)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrKeyNotFound),
				errors.Is(err, auth.ErrKeyRevoked),
				errors.Is(err, auth.ErrKeyExpired),
				errors.Is(err, auth.ErrSessionInvalid),
				errors.Is(err, auth.ErrSessionNotFound):
				s.logger.DebugContext(r.Context(), "credential rejected",
					"request_id", httpserver.RequestIDFrom(r.Context()),
					"reason", err.Error())
				s.unauthorized(w, r)
			default:
				s.fail(w, r, err)
			}
			return
		}
		rateKey := p.UserID.String()
		if p.UserID == uuid.Nil {
			rateKey = p.KeyID.String()
		}
		if s.limiter != nil && !s.limiter.Allow(rateKey) {
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		ctx := WithPrincipal(r.Context(), p)
		if p.KeyID != uuid.Nil {
			ctx = httpserver.WithClientID(ctx, p.KeyID.String())
		}
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="123png"`)
	writeError(w, r, http.StatusUnauthorized, "unauthorized", "a valid API key or session is required")
}
