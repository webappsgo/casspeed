package httputil

import "context"

type headRequestKey struct{}

// WithHeadRequest marks a request that is being dispatched through its GET route.
func WithHeadRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, headRequestKey{}, true)
}

// IsHeadRequest reports whether the request was originally a HEAD request.
func IsHeadRequest(ctx context.Context) bool {
	value, _ := ctx.Value(headRequestKey{}).(bool)
	return value
}
