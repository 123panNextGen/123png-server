package api

import (
	"context"
	"errors"
	"net/http"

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

// require authenticates the request, enforces the scope, applies the per-key
// rate limit and then calls next.
func (s *Server) require(scope auth.Scope, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := auth.BearerToken(r.Header.Get("Authorization"), r.Header.Get("X-API-Key"))
		if !ok || !auth.ValidTokenShape(token) {
			s.unauthorized(w, r)
			return
		}
		key, err := s.keys.FindAPIKey(r.Context(), auth.HashToken(token))
		if err != nil {
			if errors.Is(err, auth.ErrKeyNotFound) || errors.Is(err, auth.ErrKeyRevoked) {
				s.logger.DebugContext(r.Context(), "api key rejected",
					"request_id", httpserver.RequestIDFrom(r.Context()),
					"reason", err.Error())
				s.unauthorized(w, r)
				return
			}
			s.fail(w, r, err)
			return
		}
		p := key.Principal()
		if !p.Has(scope) {
			writeError(w, r, http.StatusForbidden, "forbidden", "the api key lacks the required scope")
			return
		}
		if s.limiter != nil && !s.limiter.Allow(p.KeyID.String()) {
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		ctx := WithPrincipal(r.Context(), p)
		ctx = httpserver.WithClientID(ctx, p.KeyID.String())
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="123png"`)
	writeError(w, r, http.StatusUnauthorized, "unauthorized", "a valid API key is required")
}
