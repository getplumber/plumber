package gitlab

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepoFSOpen(t *testing.T) {
	t.Parallel()
	type want struct {
		data     string
		error    string
		requests int
	}
	tests := []struct {
		name  string
		file  string
		route route
		want  want
	}{
		{name: "file, read once", file: "ci/a.yml", route: route{body: "a: {}\n"}, want: want{data: "a: {}\n", requests: 1}},
		{name: "missing file", file: "ci/a.yml", route: route{status: http.StatusNotFound}, want: want{error: "open g/p/ci/a.yml: file does not exist", requests: 1}},
		{
			name: "refused", file: "ci/a.yml", route: route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			want: want{error: "read ci/a.yml of g/p: ", requests: 1},
		},
		{name: "invalid path", file: "/ci/a.yml", want: want{error: "open /ci/a.yml: invalid argument"}},
		{name: "root", file: ".", want: want{error: "open .: invalid argument"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := projectRoutes("", "abc")
			routes[rawPath("g/p", "ci/a.yml", "abc")] = tt.route
			srv, _ := server(t, routes)
			c := testClient(srv, &bytes.Buffer{}, "")
			s, err := c.session(t.Context())
			require.NoError(t, err)
			for range 2 {
				f, err := (repoFS{ctx: t.Context(), s: s}).Open(tt.file)
				if tt.want.error != "" {
					require.ErrorContains(t, err, tt.want.error)
					continue
				}
				require.NoError(t, err)
				data, err := io.ReadAll(f)
				require.NoError(t, err)
				require.NoError(t, f.Close())
				assert.Equal(t, tt.want.data, string(data))
			}
			assert.Equal(t, int64(2+tt.want.requests), c.requests.Load())
		})
	}
}
