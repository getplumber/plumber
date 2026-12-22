package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

const graphqlPath = "/api/graphql"

func TestReaderGraphql(t *testing.T) {
	t.Parallel()
	type want struct {
		name   string
		reason string
	}
	tests := []struct {
		name  string
		route route
		want  want
	}{
		{name: "the data", route: route{body: `{"data": {"name": "x"}}`}, want: want{name: "x"}},
		{name: "null data", route: route{body: `{"data": null}`}},
		{name: "errors in a 200 answer", route: route{body: `{"errors": [{"message": "no such field"}]}`}, want: want{reason: "GraphQL query refused: no such field"}},
		{name: "a failed call", route: route{status: http.StatusBadRequest, body: `{"errors": [{"message": "bad"}]}`}, want: want{reason: "call failed (400)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{graphqlPath: tt.route}))
			var data struct {
				Name string `json:"name"`
			}
			err := testReader(t, srv, &bytes.Buffer{}).graphql(t.Context(), "query", "g/p", &data)
			got := want{name: data.Name}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
