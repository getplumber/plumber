package schema

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/schema/github"
	"github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

func TestPlumber(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	const control = `{"container":{"image_must_not_use_forbidden_tags":{"tags":["latest","dev","development","staging","main","master"],"must_be_pinned_by_digest":true}}}`
	tests := []struct {
		name    string
		plumber Plumber
		want    want
	}{
		{name: "github", plumber: Plumber{Github: github.Default()}, want: want{json: `{"github":` + control + `}`}},
		{name: "gitlab", plumber: Plumber{Gitlab: gitlab.Default()}, want: want{json: `{"gitlab":` + control + `}`}},
		{name: "no control", plumber: Plumber{Github: &github.Github{}}, want: want{json: `{"github":{}}`}},
		{name: "no provider", want: want{json: `{}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.plumber)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}
