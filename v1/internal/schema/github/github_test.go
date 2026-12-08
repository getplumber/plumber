package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefault(t *testing.T) {
	t.Parallel()
	type want struct {
		schema *Github
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "every control at its default",
			want: want{schema: &Github{Container: Container{ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
				Tags:                 []string{"latest", "dev", "development", "staging", "main", "master"},
				MustBePinnedByDigest: true,
			}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Default()
			assert.Equal(t, tt.want.schema, got)
			// Each call returns its own values, so a caller can change one.
			got.Container.ImageMustNotUseForbiddenTags.Tags[0] = "changed"
			assert.Equal(t, tt.want.schema, Default())
		})
	}
}
