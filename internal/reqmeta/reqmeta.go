// Package reqmeta carries per-request metadata (request id, peer address,
// user agent) through the context without coupling the service layer to the
// HTTP transport.
package reqmeta

import "context"

// Meta describes the origin of a request.
type Meta struct {
	RequestID  string
	RemoteAddr string
	UserAgent  string
}

type ctxKey struct{}

// With stores metadata in ctx.
func With(ctx context.Context, m Meta) context.Context {
	return context.WithValue(ctx, ctxKey{}, m)
}

// From returns metadata stored in ctx, or the zero value.
func From(ctx context.Context) Meta {
	if m, ok := ctx.Value(ctxKey{}).(Meta); ok {
		return m
	}
	return Meta{}
}
