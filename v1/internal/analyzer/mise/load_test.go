package mise

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		configs      []string
		lockfiles    []string
		toolVersions []string
		local        []string
		unread       []string
	}
	tests := []struct {
		name    string
		files   map[string]string
		links   map[string]string
		tracked []string
		needs   []check.Need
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
			want:    want{configs: []string{"a/mise.local.toml", "mise.toml"}, local: []string{"a/mise.local.toml"}, unread: []string{}},
		},
		{
			name: "the lockfiles the configs use",
			files: map[string]string{
				"mise.toml": "", "mise.lock": "", "a/mise.toml": "", "a/mise.lock": "", "b/mise.toml": "", "b/mise.lock": "[", "c/mise.lock": "",
				".tool-versions": "jq 1", "mise.local.toml": "", "mise.local.lock": "[",
			},
			tracked: []string{"mise.lock", "b/mise.lock", "mise.local.toml"},
			needs:   []check.Need{need.Lockfiles},
			want:    want{configs: []string{"a/mise.toml", "b/mise.toml", "mise.local.toml", "mise.toml"}, local: []string{"mise.local.toml"}, lockfiles: []string{"mise.lock"}, unread: []string{"b/mise.lock (b/mise.toml)"}},
		},
		{
			name:    "the lockfiles of local configs",
			files:   map[string]string{"mise.local.toml": "", "mise.local.lock": ""},
			tracked: []string{"mise.local.toml", "mise.local.lock"},
			needs:   []check.Need{need.Lockfiles, need.LocalLockfiles},
			want:    want{configs: []string{"mise.local.toml"}, local: []string{"mise.local.toml"}, lockfiles: []string{"mise.local.lock"}, unread: []string{}},
		},
		{
			name:    "a lockfile linked to nothing isn't a missing one",
			files:   map[string]string{"mise.toml": "", "mise.ci.toml": ""},
			links:   map[string]string{"mise.lock": "gone"},
			tracked: []string{"mise.lock"},
			needs:   []check.Need{need.Lockfiles},
			want:    want{configs: []string{"mise.ci.toml", "mise.toml"}, unread: []string{"mise.lock (mise.toml)"}},
		},
		{
			name:  "asdf's files aren't read in a repository without mise",
			links: map[string]string{".tool-versions": "gone"},
			needs: []check.Need{need.ToolVersions},
			want:  want{configs: []string{}, unread: []string{}},
		},
		{
			name:  "the .tool-versions files",
			files: map[string]string{"a/.tool-versions": "jq 1", "mise.lock": "", "mise.toml": ""},
			links: map[string]string{".tool-versions": "gone"},
			needs: []check.Need{need.ToolVersions},
			want:  want{configs: []string{"mise.toml"}, toolVersions: []string{"a/.tool-versions"}, unread: []string{".tool-versions"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			on := control.Toggle{Enabled: true}
			ck := check.New("x", "", on, func(*document.Document) (any, error) { return struct{}{}, nil }).Reads(tt.needs...)
			controls := []check.Control{check.NewControl("mise", on, ck)}
			doc := Load(repository(t, tt.files, tt.links), func(paths []string) []string {
				var out []string
				for _, p := range paths {
					if slices.Contains(tt.tracked, p) {
						out = append(out, p)
					}
				}
				return out
			}, controls)
			got := want{configs: []string{}, lockfiles: slices.Sorted(maps.Keys(doc.Lockfiles)), local: doc.LocalConfigs, unread: []string{}}
			for _, c := range doc.Configs {
				got.configs = append(got.configs, c.Path)
			}
			for _, f := range doc.Unread {
				require.Error(t, f.Err)
				p := f.Path
				if f.UsedBy != nil {
					p += " (" + strings.Join(f.UsedBy, " ") + ")"
				}
				got.unread = append(got.unread, p)
			}
			for _, f := range doc.ToolVersions {
				got.toolVersions = append(got.toolVersions, f.Path)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
