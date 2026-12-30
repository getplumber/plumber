package cache

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func TestSeparateCaches(t *testing.T) {
	t.Parallel()
	settings := &model.CacheSettings{SeparatedCaches: true}
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "the settings of the project",
			want: want{
				name: "separate_caches", policy: "gitlab.project.cache.separate_caches",
				needs: []check.Need{need.CacheSettings, check.Optional(need.Pipeline), check.Optional(need.SettingsVariables)},
				input: separateCachesInput{Settings: settings},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := SeparateCaches(configproject.SeparateCaches{})
			input, err := ck.Input(&document.Document{CacheSettings: settings})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
