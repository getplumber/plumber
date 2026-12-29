package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestJobOf(t *testing.T) {
	t.Parallel()
	type want struct {
		job   job
		rules []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "rules", yaml: "a:\n  rules:\n    - if: $X\n  script: [x]\n", want: want{job: job{Name: "a", File: "ci.yml", Line: 1, Only: []string{}, Except: []string{}}, rules: []string{"$X ci.yml"}}},
		{name: "only", yaml: "a:\n  only: [merge_requests]\n  script: [x]\n", want: want{job: job{Name: "a", File: "ci.yml", Line: 1, Only: []string{"merge_requests"}, Except: []string{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci, err := model.Build(model.Decode("ci.yml", []byte(tt.yaml)), nil)
			require.NoError(t, err)
			got := jobOf(ci.Jobs[0])
			var rules []string
			for _, r := range got.Rules {
				rules = append(rules, r.If+" "+r.File)
			}
			got.Rules = nil
			assert.Equal(t, tt.want, want{job: got, rules: rules})
		})
	}
}
