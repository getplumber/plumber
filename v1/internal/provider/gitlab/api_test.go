package gitlab

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func TestSessionQuery(t *testing.T) {
	t.Parallel()
	type want struct {
		name  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		route route
		want  want
	}{
		{name: "the data", route: route{body: `{"data": {"name": "x"}}`}, want: want{name: "x", error: assert.NoError}},
		{name: "null data", route: route{body: `{"data": null}`}, want: want{error: assert.NoError}},
		{name: "errors in a 200 answer", route: route{body: `{"errors": [{"message": "no such field"}]}`}, want: want{error: errorContains("GraphQL query refused: no such field")}},
		{name: "a failed call", route: route{status: http.StatusBadRequest, body: `{"errors": [{"message": "bad"}]}`}, want: want{error: errorContains("400")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, map[string]route{graphqlPath: tt.route})
			var data struct {
				Name string `json:"name"`
			}
			err := testSession(t, srv, gitlab.AccessTokenAuthSource{Token: "t"}).Query(t.Context(), "query", "g/p", &data)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.name, data.Name)
		})
	}
}

func TestForbidden(t *testing.T) {
	t.Parallel()
	answered := func(status int) error {
		return &gitlab.ErrorResponse{Response: &http.Response{StatusCode: status}}
	}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "401", err: answered(http.StatusUnauthorized), want: true},
		{name: "403", err: answered(http.StatusForbidden), want: true},
		{name: "404", err: answered(http.StatusNotFound)},
		{name: "another error", err: errors.New("no route")},
		{name: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Forbidden(tt.err))
		})
	}
}
