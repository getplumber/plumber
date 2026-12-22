package gitlab

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestReason(t *testing.T) {
	t.Parallel()
	type want struct {
		reason string
	}
	response := func(status int) error {
		return &gitlab.ErrorResponse{Response: &http.Response{StatusCode: status, Request: &http.Request{URL: &url.URL{}}}}
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "no Maintainer role", err: errMissingRight, want: want{reason: "missing right"}},
		{name: "settings GitLab leaves out", err: errHiddenSettings, want: want{reason: "missing right"}},
		{name: "refused", err: response(http.StatusForbidden), want: want{reason: "missing right"}},
		{name: "no token", err: response(http.StatusUnauthorized), want: want{reason: "missing right"}},
		{name: "a server error", err: response(http.StatusBadGateway), want: want{reason: "call failed (502)"}},
		{name: "a GraphQL query refused", err: &gitlab.GraphQLResponseError{Err: response(http.StatusBadRequest)}, want: want{reason: "call failed (400)"}},
		{name: "a file", err: &fs.PathError{Op: "read", Path: "/w/deploy.sh", Err: errors.New("is a directory")}, want: want{reason: "is a directory"}},
		{name: "anything else", err: errors.New("connection reset"), want: want{reason: "connection reset"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{reason: reason(tt.err)})
		})
	}
}

func TestMissingRightErrorError(t *testing.T) {
	t.Parallel()
	type want struct {
		message string
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "its text", err: errMissingRight, want: want{message: "the token needs the Maintainer role"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{message: tt.err.Error()})
		})
	}
}
