package httpserver

import (
	"net/http"

	"github.com/123panNextGen/123png-server/internal/reqmeta"
)

// RequestMeta stores transport metadata (request id, peer address, user agent)
// in the request context for audit logging.
func RequestMeta() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta := reqmeta.Meta{
				RequestID:  RequestIDFrom(r.Context()),
				RemoteAddr: r.RemoteAddr,
				UserAgent:  r.UserAgent(),
			}
			next.ServeHTTP(w, r.WithContext(reqmeta.With(r.Context(), meta)))
		})
	}
}
