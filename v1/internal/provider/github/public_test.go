package github

import (
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func packets(lines ...string) string {
	var out strings.Builder
	for _, line := range lines {
		if line != "" {
			fmt.Fprintf(&out, "%04x", len(line)+4)
		} else {
			out.WriteString("0000")
		}
		out.WriteString(line)
	}
	return out.String()
}

func TestClientPublic(t *testing.T) {
	t.Parallel()
	assert.NotNil(t, (&Client{host: "github.com"}).public())
	assert.Nil(t, (&Client{host: "ghes.example.com"}).public())
}

func TestPublicRefs(t *testing.T) {
	t.Parallel()
	const address = "/acme/a/info/refs?service=git-upload-pack"
	type want struct {
		refs  map[string]string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		route route
		want  want
	}{
		{name: "public", route: route{body: packets("# service=git-upload-pack\n", "", "abc refs/heads/main\n", "")}, want: want{refs: map[string]string{"refs/heads/main": "abc"}, error: assert.NoError}},
		{name: "private", route: route{status: http.StatusUnauthorized}, want: want{error: func(t assert.TestingT, err error, args ...any) bool {
			return assert.ErrorIs(t, err, fs.ErrNotExist, args...)
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, map[string]route{address: tt.route})
			refs, err := testClient(srv, got, "", "").public().Refs(t.Context(), "acme", "a")
			tt.want.error(t, err)
			assert.Equal(t, tt.want.refs, refs)
			assert.Equal(t, []string{"https://github.com" + address}, got.get())
			assert.Equal(t, []string{""}, got.auths())
		})
	}
}

func TestPublicFile(t *testing.T) {
	t.Parallel()
	const address = "/acme/a/abc/sub%20dir/action.yml"
	type want struct {
		text  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{name: "a file", routes: map[string]route{address: {body: "runs: {}"}}, want: want{text: "runs: {}", error: assert.NoError}},
		{name: "no file", want: want{error: func(t assert.TestingT, err error, args ...any) bool {
			return assert.ErrorIs(t, err, fs.ErrNotExist, args...)
		}}},
		{name: "a failed call", routes: map[string]route{address: {status: http.StatusTooManyRequests}}, want: want{error: errorContains("429")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			body, err := testClient(srv, got, "", "").public().File(t.Context(), "acme", "a", "abc", "sub dir/action.yml")
			assert.Equal(t, []string{"https://raw.githubusercontent.com" + address}, got.get())
			assert.Equal(t, []string{""}, got.auths())
			if !tt.want.error(t, err) || err != nil {
				return
			}
			text, err := io.ReadAll(body)
			require.NoError(t, err)
			require.NoError(t, body.Close())
			assert.Equal(t, tt.want.text, string(text))
		})
	}
}

func TestPublicREST(t *testing.T) {
	t.Parallel()
	type want struct {
		immutable bool
		error     assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{name: "an answer", routes: map[string]route{"/repos/acme/a": {body: `{"immutable": true, "id": 1}`}}, want: want{immutable: true, error: assert.NoError}},
		{name: "a failed call", routes: map[string]route{"/repos/acme/a": {status: http.StatusTooManyRequests}}, want: want{error: errorContains("429")}},
		{name: "not found", want: want{error: func(t assert.TestingT, err error, args ...any) bool {
			return assert.ErrorIs(t, err, fs.ErrNotExist, args...)
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var answer struct {
				Immutable bool `json:"immutable"`
			}
			tt.want.error(t, testClient(srv, got, "", "").public().REST(t.Context(), "repos/acme/a", &answer))
			assert.Equal(t, tt.want.immutable, answer.Immutable)
			assert.Equal(t, []string{api + "/repos/acme/a"}, got.get())
			assert.Equal(t, []string{""}, got.auths())
		})
	}
}

func TestEscapePath(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "a%20b/c%3F.yml", EscapePath("a b/c?.yml"))
}

func TestParseRefs(t *testing.T) {
	t.Parallel()
	type want struct {
		refs  map[string]string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "nothing", want: want{refs: map[string]string{}, error: assert.NoError}},
		{
			name: "an annotated tag and its commit, with no capabilities",
			text: packets("# service=git-upload-pack\n", "", "a HEAD\x00multi_ack thin-pack\n", "b refs/heads/main\n", "c refs/tags/v1\n", "d refs/tags/v1^{}\n", ""),
			want: want{refs: map[string]string{"HEAD": "a", "refs/heads/main": "b", "refs/tags/v1": "c", "refs/tags/v1^{}": "d"}, error: assert.NoError},
		},
		{name: "cut in a line", text: packets("a refs/heads/main\n")[:10], want: want{error: errorContains("unexpected EOF")}},
		{name: "cut before a line", text: packets("a refs/heads/main\n")[:4], want: want{error: errorContains("unexpected EOF")}},
		{name: "cut in a size", text: "00", want: want{error: errorContains("unexpected EOF")}},
		{name: "not a list of refs", text: "<html>", want: want{error: errorContains(`"<htm" isn't the size of a packet`)}},
		{name: "a size that is too small", text: "0003", want: want{error: errorContains(`"0003" isn't the size of a packet`)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, err := parseRefs(strings.NewReader(tt.text))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.refs, refs)
		})
	}
}
