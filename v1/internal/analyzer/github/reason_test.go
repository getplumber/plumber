package github

import (
	"errors"
	"io/fs"
	"net/http"
	"testing"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/stretchr/testify/assert"
)

func TestReason(t *testing.T) {
	t.Parallel()
	answered := func(kind string) error {
		return &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Type: kind, Message: "something went wrong"}}}
	}
	type want struct {
		reason string
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "403", err: &ghapi.HTTPError{StatusCode: http.StatusForbidden}, want: want{reason: "missing right"}},
		{
			name: "403 past the rate limit",
			err:  &ghapi.HTTPError{StatusCode: http.StatusForbidden, Headers: http.Header{"X-Ratelimit-Remaining": {"0"}}},
			want: want{reason: "rate limit reached"},
		},
		{
			name: "403 past the secondary rate limit",
			err:  &ghapi.HTTPError{StatusCode: http.StatusForbidden, Headers: http.Header{"Retry-After": {"60"}}},
			want: want{reason: "rate limit reached"},
		},
		{name: "429", err: &ghapi.HTTPError{StatusCode: http.StatusTooManyRequests}, want: want{reason: "rate limit reached"}},
		{name: "502", err: &ghapi.HTTPError{StatusCode: http.StatusBadGateway}, want: want{reason: "call failed (502)"}},
		{name: "repository not found", err: answered("NOT_FOUND"), want: want{reason: "not found, or the token can't read it"}},
		{name: "repository refused", err: answered("FORBIDDEN"), want: want{reason: "missing right"}},
		{name: "GraphQL rate limit", err: answered("RATE_LIMITED"), want: want{reason: "rate limit reached"}},
		{name: "another GraphQL error", err: answered("OTHER"), want: want{reason: "something went wrong"}},
		{name: "file", err: &fs.PathError{Op: "open", Path: "x", Err: fs.ErrPermission}, want: want{reason: "permission denied"}},
		{name: "another error", err: errors.New("boom"), want: want{reason: "boom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.reason, reason(tt.err))
		})
	}
}
