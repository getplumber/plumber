package github

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestList(t *testing.T) {
	t.Parallel()
	type want struct {
		names   []string
		more    bool
		queries int64
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name       string
		limit      int
		repository settingsRepository
		status     []int
		want       want
	}{
		{name: "every page", repository: settingsRepository{tags: versions(250)}, want: want{names: versions(250), queries: 3, error: assert.NoError}},
		{name: "up to the limit", limit: 100, repository: settingsRepository{tags: versions(250)}, want: want{names: versions(100), more: true, queries: 1, error: assert.NoError}},
		{
			name: "a query GitHub gives up on is asked again with smaller pages", limit: 100,
			repository: settingsRepository{tags: versions(250)}, status: []int{http.StatusBadGateway},
			want: want{names: versions(100), more: true, queries: 2, error: assert.NoError},
		},
		{name: "given up twice", status: []int{http.StatusBadGateway, http.StatusBadGateway}, want: want{queries: 2, error: assert.Error}},
		{name: "a null list", repository: settingsRepository{missing: []string{"next"}}, want: want{queries: 1, error: errorContains("no answer")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, queries := gitHub(t, "github.com", tt.repository.answer, func(map[string]string) int {
				if len(tt.status) == 0 {
					return 0
				}
				code := tt.status[0]
				tt.status = tt.status[1:]
				return code
			})
			s, err := client.Session(t.Context())
			require.NoError(t, err)
			refs, more, err := list[refAnswer](t.Context(), s, search(tagPrefix, "v", byDate, refFields, tt.limit))
			tt.want.error(t, err)
			var names []string
			for _, r := range refs {
				names = append(names, r.Name)
			}
			assert.Equal(t, tt.want.names, names)
			assert.Equal(t, tt.want.more, more)
			assert.Equal(t, tt.want.queries, queries.Load())
		})
	}
}
