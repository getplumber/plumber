package document

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestDocumentProblems(t *testing.T) {
	t.Parallel()
	assert.Empty(t, new(Document).Problems())
}

func config(path string) *Config {
	location, _ := model.Locate(path)
	return &Config{Config: &model.Config{Plumber: model.ConfigFacts{Path: path}}, Location: location}
}

func monorepo(path string) *Config {
	c := config(path)
	c.Monorepo.Lockfile = true
	return c
}

func unread(path string) *Config {
	c := config(path)
	c.Unread = true
	return c
}

func set(path string, on bool) *Config {
	c := config(path)
	c.Settings.Lockfile = &on
	return c
}

func TestDocumentPairLockfiles(t *testing.T) {
	t.Parallel()
	type want struct {
		path  string
		known bool
		setBy []string
	}
	tests := []struct {
		name    string
		config  *Config
		others  []*Config
		folders []string
		want    want
	}{
		{name: "beside the config", config: config("a/mise.toml"), want: want{path: "a/mise.lock", known: true}},
		{name: "one for the monorepo", config: config("a/mise.ci.toml"), others: []*Config{monorepo("mise.toml")}, want: want{path: "mise.ci.lock", known: true}},
		{name: "the root config uses it too", config: config(".mise/config.toml"), others: []*Config{monorepo("mise.toml")}, want: want{path: "mise.lock", known: true}},
		{name: "in .config with the root config", config: config("a/mise.toml"), others: []*Config{monorepo(".config/mise.toml")}, want: want{path: ".config/mise.lock", known: true}},
		{
			name:   "only a shared root config moves it",
			config: config("a/mise.toml"),
			others: []*Config{monorepo("b/mise.toml"), monorepo("mise.ci.toml"), monorepo("mise.local.toml"), monorepo("mise/conf.d/x.local.toml")},
			want:   want{path: "a/mise.lock", known: true},
		},
		{name: "a root config that can't be read", config: set("a/mise.toml", true), others: []*Config{unread("mise.toml")}, want: want{path: "a/mise.lock", setBy: []string{"a/mise.toml"}}},
		{name: "a root folder that can't be read", config: set("a/mise.toml", true), folders: []string{".mise"}, want: want{path: "a/mise.lock", setBy: []string{"a/mise.toml"}}},
		{
			name:   "another root config settles where it is",
			config: set("a/mise.toml", true),
			others: []*Config{unread("mise.toml"), monorepo(".mise.toml")},
			want:   want{path: "mise.lock", known: true, setBy: []string{"a/mise.toml"}},
		},
		{name: "set by a parent", config: config("a/b/mise.toml"), others: []*Config{set("mise.toml", false)}, want: want{path: "a/b/mise.lock", known: true, setBy: []string{"mise.toml"}}},
		{
			name:   "set by the closest parent",
			config: config("a/b/mise.toml"),
			others: []*Config{set("a/.mise.toml", true), set("a/mise.toml", false), set("mise.toml", false)},
			want:   want{path: "a/b/mise.lock", known: true, setBy: []string{"a/.mise.toml", "a/mise.toml"}},
		},
		{
			name:   "one environment or one person doesn't set it",
			config: config("a/mise.toml"),
			others: []*Config{set("mise.ci.toml", false), set("mise.local.toml", false), set("mise/conf.d/x.local.toml", false)},
			want:   want{path: "a/mise.lock", known: true},
		},
		{name: "a parent that can't be read", config: config("a/b/mise.toml"), others: []*Config{unread("a/mise.toml")}, want: want{path: "a/b/mise.lock"}},
		{name: "a config beside it that can't be read", config: config("mise.toml"), others: []*Config{unread(".mise.toml")}, want: want{path: "mise.lock"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := Document{Configs: append(tt.others, tt.config), UnreadFolders: tt.folders}
			d.PairLockfiles()
			got := want{path: tt.config.Lockfile.Path, known: tt.config.Lockfile.Known}
			for _, by := range tt.config.Lockfile.SetBy {
				got.setBy = append(got.setBy, by.Plumber.Path)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDocumentLockedMode(t *testing.T) {
	t.Parallel()
	config := func(project, environment string, locked *bool, root bool) *Config {
		return &Config{Config: &model.Config{Settings: model.Settings{Locked: locked}, ToolConfig: model.ToolConfig{Locked: root}}, Location: model.Location{Project: project, Environment: environment}}
	}
	tests := []struct {
		name    string
		configs []*Config
		want    bool
	}{
		{name: "nothing said", configs: []*Config{config("app", "", nil, false)}},
		{name: "in the config", configs: []*Config{config("app", "", new(true), false)}, want: true},
		{name: "in a folder above", configs: []*Config{config("", "", new(true), false)}, want: true},
		{name: "turned off below", configs: []*Config{config("", "", new(true), false), config("app", "", new(false), false)}},
		{name: "in another folder", configs: []*Config{config("web", "", new(true), false)}},
		{name: "in a config for MISE_ENV", configs: []*Config{config("app", "ci", new(true), false)}},
		{name: "for the tools of the folder", configs: []*Config{config("app", "", nil, true)}, want: true},
		{name: "for the tools of a folder above", configs: []*Config{config("", "", nil, true)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, (&Document{Configs: tt.configs}).LockedMode("app"))
		})
	}
}

func TestDocumentReadConfigs(t *testing.T) {
	t.Parallel()
	a, b, c := &Config{}, &Config{Unread: true}, &Config{}
	d := &Document{Configs: []*Config{a, b, c}}
	assert.Equal(t, []*Config{a, c}, slices.Collect(d.ReadConfigs()))
	for first := range d.ReadConfigs() {
		assert.Same(t, a, first)
		break
	}
}
