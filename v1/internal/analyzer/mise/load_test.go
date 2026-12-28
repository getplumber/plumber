package mise

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		configs []string
		unread  []string
	}
	tests := []struct {
		name    string
		files   map[string]string
		links   map[string]string
		tracked []string
		want    want
	}{
		{name: "no config", want: want{configs: []string{}, unread: []string{}}},
		{
			name:  "a file that isn't TOML is still a config",
			files: map[string]string{"a/mise.toml": "[tools\n", "mise.toml": "[tools]\n"},
			want:  want{configs: []string{"a/mise.toml", "mise.toml"}, unread: []string{"a/mise.toml"}},
		},
		{
			name:  "links that go nowhere, out of the repository or to a folder",
			files: map[string]string{"dir/f": ""},
			links: map[string]string{"mise.toml": "gone", ".mise.toml": "../outside", "mise.ci.toml": "dir"},
			want: want{
				configs: []string{".mise.toml", "mise.ci.toml", "mise.toml"},
				unread:  []string{".mise.toml", "mise.ci.toml", "mise.toml"},
			},
		},
		{
			name:  "a file too large to parse",
			files: map[string]string{"mise.toml": strings.Repeat("#", maxBytes+1), "a/mise.toml": strings.Repeat("#", maxBytes)},
			want:  want{configs: []string{"a/mise.toml", "mise.toml"}, unread: []string{"mise.toml"}},
		},
		{
			name:    "a local config only when git tracks it",
			files:   map[string]string{"mise.toml": "", "mise.local.toml": "", "a/mise.local.toml": ""},
			tracked: []string{"a/mise.local.toml"},
			want:    want{configs: []string{"a/mise.local.toml", "mise.toml"}, unread: []string{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := Load(repository(t, tt.files, tt.links), func([]string) []string { return tt.tracked })
			got := want{configs: []string{}, unread: []string{}}
			for _, c := range doc.Configs {
				got.configs = append(got.configs, c.Path)
			}
			for _, f := range doc.Unread {
				require.Error(t, f.Err)
				got.unread = append(got.unread, f.Path)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
