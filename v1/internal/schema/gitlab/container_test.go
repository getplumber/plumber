package gitlab

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestContainer checks the JSON of Container: its keys are the paths of the
// controls and the config keys their policies read.
func TestContainer(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name      string
		container Container
		want      want
	}{
		{name: "control left out", want: want{json: `{}`}},
		{
			name: "control set",
			container: Container{ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
				Tags:                 []string{"latest"},
				MustBePinnedByDigest: true,
			}},
			want: want{json: `{"image_must_not_use_forbidden_tags": {"tags": ["latest"], "must_be_pinned_by_digest": true}}`},
		},
		{
			name:      "control set to its zero value",
			container: Container{ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{}},
			want:      want{json: `{"image_must_not_use_forbidden_tags": {"tags": null, "must_be_pinned_by_digest": false}}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.container)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}
