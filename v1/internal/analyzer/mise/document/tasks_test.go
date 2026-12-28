package document

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type described struct {
	folder   string
	config   string
	unread   bool
	includes []string
	excludes []string
	disabled []string
	from     string
}

func describe(p *Project) described {
	g := described{folder: p.Folder, unread: p.Unread, excludes: p.Excludes, disabled: p.DisablePaths}
	if c := p.Config(); c != nil {
		g.config = c.Plumber.Path
	}
	if p.ExcludesUnread {
		g.excludes = append(g.excludes, "?")
	}
	if p.IncludesFrom != p.Folder {
		g.from = "includes of " + p.IncludesFrom + " "
	}
	if p.ExcludesFrom != p.Folder {
		g.from += "excludes of " + p.ExcludesFrom
	}
	for _, include := range p.Includes {
		if include.Unread {
			g.includes = append(g.includes, "?"+include.Name)
		} else {
			g.includes = append(g.includes, include.Glob)
		}
	}
	return g
}

func TestDocumentGroupProjects(t *testing.T) {
	t.Parallel()
	defaults := func(folder string) []string {
		var out []string
		for _, name := range model.DefaultTaskFolders {
			out = append(out, folder+name)
		}
		return out
	}
	tests := []struct {
		name    string
		configs map[string]string
		unread  []string
		folders []string
		want    []described
	}{
		{name: "nothing"},
		{
			name:    "one project per folder, named by its first shared config",
			configs: map[string]string{"a/mise.toml": "", "a/.config/mise/config.toml": "", "a/mise.local.toml": "", "mise.local.toml": "", "mise.ci.toml": ""},
			want:    []described{{config: "mise.local.toml", includes: defaults("")}, {folder: "a", config: "a/mise.toml", includes: defaults("a/")}},
		},
		{
			name:    "a folder whose config can't be read",
			configs: map[string]string{"a/mise.toml": ""},
			unread:  []string{"a/mise.toml"},
			folders: []string{"b/.mise"},
			want:    []described{{includes: defaults("")}, {folder: "a", config: "a/mise.toml", unread: true, includes: defaults("a/")}, {folder: "b", unread: true, includes: defaults("b/")}},
		},
		{
			name: "the first config that lists includes or excludes decides",
			configs: map[string]string{
				"mise.toml":       "[task_config]\nincludes = ['shared']\nexcludes = ['x']",
				"mise.local.toml": "[task_config]\nincludes = []",
			},
			want: []described{{config: "mise.toml", excludes: []string{"x"}}},
		},
		{
			name:    "a parent without a config has the usual folders too",
			configs: map[string]string{"a/b/mise.toml": ""},
			want:    []described{{includes: defaults("")}, {folder: "a", includes: defaults("a/")}, {folder: "a/b", config: "a/b/mise.toml", includes: defaults("a/b/")}},
		},
		{
			name:    "what only mise can resolve, or is somewhere else",
			configs: map[string]string{"a/mise.toml": "[task_config]\nincludes = ['{{config_root}}/t', '../u*', '{a,b}', '../../v', '/w', '~/x', 'git::y', '{{ env.Z }}', '{% if a %}', '[a-zA-Z]']"},
			want: []described{{includes: defaults("")}, {folder: "a", config: "a/mise.toml", includes: []string{
				"a/t", "u*", `a/\{a,b\}`, "?../../v", "?/w", "?~/x", "?git::y", "?{{ env.Z }}", "?{% if a %}", "?[a-zA-Z]",
			}}},
		},
		{
			name:    "an exclude that can't be resolved",
			configs: map[string]string{"mise.toml": "[task_config]\nincludes = ['t']\nexcludes = ['.', '**/x', '{{ env.X }}']"},
			want:    []described{{config: "mise.toml", includes: []string{"t"}, excludes: []string{".", "**/x", "?"}}},
		},
		{
			name:    "folders turned off, and characters a glob reads",
			configs: map[string]string{"[a]/mise.toml": "[task_config]\nincludes = ['t']\n[settings]\ntask.disable_paths = ['../x', '/y', '~/z']"},
			want:    []described{{includes: defaults("")}, {folder: "[a]", config: "[a]/mise.toml", includes: []string{`\[a\]/t`}, disabled: []string{"x"}}},
		},
		{
			name: "includes and excludes cascade, until a config stops them",
			configs: map[string]string{
				"mise.toml":       "[task_config]\ncascade = true\nincludes = ['shared']\nexcludes = ['x']",
				"a/mise.toml":     "",
				"a/b/mise.toml":   "[task_config]\nincludes = ['t']",
				"a/b/e/mise.toml": "[task_config]\nexcludes = ['y']",
				"a/c/mise.toml":   "[task_config]\ncascade = false",
				"a/c/d/mise.toml": "",
			},
			want: []described{
				{config: "mise.toml", includes: []string{"shared"}, excludes: []string{"x"}},
				{folder: "a", config: "a/mise.toml", from: "includes of  excludes of "},
				{folder: "a/b", config: "a/b/mise.toml", includes: []string{"a/b/t"}, from: "excludes of "},
				{folder: "a/b/e", config: "a/b/e/mise.toml", excludes: []string{"a/b/e/y"}, from: "includes of a/b "},
				{folder: "a/c", config: "a/c/mise.toml", includes: defaults("a/c/")},
				{folder: "a/c/d", config: "a/c/d/mise.toml", includes: defaults("a/c/d/")},
			},
		},
		{
			name:    "a cascade without includes leaves the usual folders",
			configs: map[string]string{"mise.toml": "[task_config]\ncascade = true", "a/mise.toml": ""},
			want:    []described{{config: "mise.toml", includes: defaults("")}, {folder: "a", config: "a/mise.toml", includes: defaults("a/")}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &Document{UnreadFolders: tt.folders}
			for name, data := range tt.configs {
				c, err := model.ParseConfig(name, []byte(data))
				require.NoError(t, err)
				location, _ := model.Locate(name)
				d.Configs = append(d.Configs, &Config{Config: c, Location: location, Unread: len(tt.unread) > 0 && tt.unread[0] == name})
			}
			d.GroupProjects()
			var got []described
			for _, p := range d.Projects {
				got = append(got, describe(p))
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
