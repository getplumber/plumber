package env

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config"
)

func TestNew(t *testing.T) {
	type want struct {
		keys []string
	}
	tests := []struct {
		name string
		env  map[string]string
		want want
	}{
		{name: "no variable", want: want{keys: []string{}}},
		{
			name: "PLUMBER_ variables, not read",
			env:  map[string]string{"PLUMBER_LOG_LEVEL": "debug", "PLUMBER_CONFIG": "custom.yaml", "PLUMBER_VERSION": "2.0"},
			want: want{keys: []string{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			assert.Equal(t, tt.want.keys, New().v.AllKeys())
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write := func(name, body string) string {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
		return name
	}
	off := write("off.yaml", "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n")
	noExt := write("custom", "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n")
	upper := write("upper.yaml", "version: \"3.0\"\nGitHub:\n  Container:\n    Enabled: false\n")
	unknown := write("unknown.yaml", "version: \"3.0\"\ngithub:\n  container:\n    not_a_real_option: true\n")
	emptyControls := write("controls.yaml", "version: \"3.0\"\ncontrols: {}\n")
	wrongType := write("type.yaml", "version: \"3.0\"\ngithub:\n  container:\n    enabled: [true]\n")
	empty := write("empty.yaml", "")
	broken := write("broken.yaml", "version: \"3.0\"\ngithub: [controls\n")
	list := write("list.yaml", "- a\n")
	static := write("static.yaml", "version: \"3.0\"\nanalyze:\n  min_score:\n    static: A\n")
	letter := write("letter.yaml", "version: \"3.0\"\nanalyze:\n  min_score: B\n")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "other"), 0o700))
	for _, name := range []string{".plumber.yml", ".plumber.json", ".plumber.env"} {
		write(filepath.Join("other", name), "version: \"2.0\"\n")
	}
	type want struct {
		change func(c *config.Config)
		file   string
		is     error
		error  string
	}
	tests := []struct {
		name        string
		opts        LoaderOptions
		envPath     string
		env         map[string]string
		args        []string
		first       *LoaderOptions
		cwd         string
		defaultFile string
		want        want
	}{
		{name: "PLUMBER_CONFIG names the file", envPath: off, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: off}},
		{name: "the flag wins over PLUMBER_CONFIG", opts: LoaderOptions{Config: off}, envPath: "missing.yaml", want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: off}},
		{name: "missing file in PLUMBER_CONFIG", envPath: "missing.yaml", want: want{is: fs.ErrNotExist, error: "open missing.yaml"}},
		{name: "no config", opts: LoaderOptions{NoConfig: true}, envPath: off, defaultFile: "version: \"2.0\"\n", want: want{change: func(*config.Config) {}}},
		{name: "named file", opts: LoaderOptions{Config: off}, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: off}},
		{name: "file without extension", opts: LoaderOptions{Config: noExt}, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: noExt}},
		{name: "keys in another case", opts: LoaderOptions{Config: upper}, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: upper}},
		{name: "v0 empty controls", opts: LoaderOptions{Config: emptyControls}, want: want{error: "read controls.yaml: this is a v0 configuration"}},
		{name: "no path, no default file", want: want{change: func(*config.Config) {}}},
		{
			name:        "no path, default file",
			defaultFile: "version: \"3.0\"\ngitlab:\n  container:\n    enabled: false\n",
			want:        want{change: func(c *config.Config) { c.Gitlab.Container.Enabled = false }, file: filepath.Join(dir, config.DefaultFile)},
		},
		{
			name:        "no path, default file in a parent",
			cwd:         "sub",
			defaultFile: "version: \"3.0\"\ngitlab:\n  container:\n    enabled: false\n",
			want:        want{change: func(c *config.Config) { c.Gitlab.Container.Enabled = false }, file: filepath.Join(dir, config.DefaultFile)},
		},
		{name: "no path, other extensions ignored", cwd: "other", want: want{change: func(*config.Config) {}}},
		{
			name: "PLUMBER_VERSION leaves the file alone",
			opts: LoaderOptions{Config: off},
			env:  map[string]string{"PLUMBER_VERSION": "2.0", "PLUMBER_GITHUB": "x"},
			want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }, file: off},
		},
		{name: "a second load forgets the first file", first: &LoaderOptions{Config: off}, want: want{change: func(*config.Config) {}}},
		{name: "no path, invalid default file", defaultFile: "version: \"2.0\"\n", want: want{error: "/.plumber.yaml: this is a v0 configuration"}},
		{name: "missing named file", opts: LoaderOptions{Config: "missing.yaml"}, want: want{is: fs.ErrNotExist, error: "read the configuration: open missing.yaml"}},
		{name: "empty file", opts: LoaderOptions{Config: empty}, want: want{error: `read empty.yaml: version is missing (want "3.0")`}},
		{name: "broken YAML", opts: LoaderOptions{Config: broken}, want: want{error: "read broken.yaml: parse the configuration: yaml: line "}},
		{name: "not a mapping", opts: LoaderOptions{Config: list}, want: want{error: "read list.yaml: parse the configuration: "}},
		{name: "directory", opts: LoaderOptions{Config: "sub"}, want: want{error: "read the configuration: "}},
		{name: "unknown key", opts: LoaderOptions{Config: unknown}, want: want{error: `read unknown.yaml: unknown key "github.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`}},
		{name: "value of the wrong type", opts: LoaderOptions{Config: wrongType}, want: want{error: "read type.yaml: decode the configuration: "}},
		{name: "nothing set", want: want{change: func(*config.Config) {}}},
		{name: "file only", opts: LoaderOptions{Config: static}, want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Static: "A"} }, file: static}},
		{
			name: "variable over file",
			opts: LoaderOptions{Config: letter},
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "C"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Overall: "C"} }, file: letter},
		},
		{
			name: "variable over a stage map",
			opts: LoaderOptions{Config: static},
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "C"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Overall: "C"} }, file: static},
		},
		{
			name: "flag over all",
			opts: LoaderOptions{Config: static},
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "C"},
			args: []string{"--min-score", "D"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Overall: "D"} }, file: static},
		},
		{
			name: "empty variable",
			opts: LoaderOptions{Config: letter},
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": ""},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Overall: "B"} }, file: letter},
		},
		{
			name: "empty flag",
			opts: LoaderOptions{Config: letter},
			args: []string{"--min-score", ""},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = &config.MinScore{Overall: "B"} }, file: letter},
		},
		{
			name: "depth from variable",
			env:  map[string]string{"PLUMBER_ANALYZE_RESOLVE_DEPTH": "max"},
			want: want{change: func(c *config.Config) { c.Analyze.ResolveDepth = config.ResolveDepth{Max: true} }},
		},
		{
			name: "flag with no config",
			opts: LoaderOptions{NoConfig: true},
			args: []string{"--resolve-depth", "2"},
			want: want{change: func(c *config.Config) { c.Analyze.ResolveDepth = config.ResolveDepth{Levels: 2} }},
		},
		{name: "bad flag", args: []string{"--min-score", "Z"}, want: want{error: `min_score: "Z" is not a letter from A to E`}},
		{
			name: "unlisted variable",
			env:  map[string]string{"PLUMBER_GITHUB_CONTAINER_ENABLED": "false", "PLUMBER_GITHUB.CONTAINER.ENABLED": "false"},
			want: want{change: func(*config.Config) {}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(filepath.Join(dir, config.DefaultFile)))
			if tt.defaultFile != "" {
				write(config.DefaultFile, tt.defaultFile)
			}
			t.Chdir(filepath.Join(dir, tt.cwd))
			t.Setenv("PLUMBER_CONFIG", tt.envPath)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			e, flags := newBound(t)
			require.NoError(t, flags.Parse(tt.args))
			if tt.first != nil {
				_, _, err := e.Load(*tt.first)
				require.NoError(t, err)
			}
			got, path, err := e.Load(tt.opts)
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				if tt.want.is != nil {
					require.ErrorIs(t, err, tt.want.is)
				}
				return
			}
			require.NoError(t, err)
			want := config.Default()
			tt.want.change(want)
			assert.Equal(t, want, got)
			assert.Equal(t, tt.want.file, path)
		})
	}
}

func newBound(t *testing.T) (*Env, *pflag.FlagSet) {
	t.Helper()
	e := New()
	flags := pflag.NewFlagSet("analyze", pflag.ContinueOnError)
	flags.String("min-score", "", "")
	flags.String("resolve-depth", "", "")
	e.BindFlag("analyze.min_score", flags.Lookup("min-score"))
	e.BindFlag("analyze.resolve_depth", flags.Lookup("resolve-depth"))
	e.BindEnv("analyze.min_score", "PLUMBER_ANALYZE_MIN_SCORE")
	e.BindEnv("analyze.resolve_depth", "PLUMBER_ANALYZE_RESOLVE_DEPTH")
	return e, flags
}

func TestInFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("github.yaml", []byte("version: \"3.0\"\nGitHub:\n  container:\n    enabled: false\n"), 0o600))
	type want struct {
		github bool
		gitlab bool
	}
	tests := []struct {
		name  string
		opts  LoaderOptions
		first *LoaderOptions
		want  want
	}{
		{name: "file with only github", opts: LoaderOptions{Config: "github.yaml"}, want: want{github: true}},
		{name: "no config", opts: LoaderOptions{NoConfig: true}},
		{name: "a second load forgets the first file", first: &LoaderOptions{Config: "github.yaml"}, opts: LoaderOptions{NoConfig: true}},
		{name: "not loaded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PLUMBER_CONFIG", "")
			t.Setenv("PLUMBER_ANALYZE_MIN_SCORE", "A")
			e, _ := newBound(t)
			if tt.first != nil {
				_, _, err := e.Load(*tt.first)
				require.NoError(t, err)
			}
			if tt.opts != (LoaderOptions{}) {
				_, _, err := e.Load(tt.opts)
				require.NoError(t, err)
			}
			assert.Equal(t, tt.want.github, e.InFile("github"))
			assert.Equal(t, tt.want.gitlab, e.InFile("gitlab"))
			assert.False(t, e.InFile("analyze"))
		})
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.Mkdir("sub", 0o700))
	type want struct {
		path string
	}
	tests := []struct {
		name        string
		flag        string
		envPath     string
		cwd         string
		defaultFile bool
		want        want
	}{
		{name: "flag", flag: "a.yaml", envPath: "b.yaml", want: want{path: "a.yaml"}},
		{name: "PLUMBER_CONFIG", envPath: "b.yaml", want: want{path: "b.yaml"}},
		{name: "default file in the working directory", defaultFile: true, want: want{path: filepath.Join(dir, config.DefaultFile)}},
		{name: "default file in a parent", defaultFile: true, cwd: "sub", want: want{path: filepath.Join(dir, config.DefaultFile)}},
		{name: "no file", want: want{path: ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(filepath.Join(dir, config.DefaultFile)))
			if tt.defaultFile {
				require.NoError(t, os.WriteFile(filepath.Join(dir, config.DefaultFile), nil, 0o600))
			}
			t.Chdir(filepath.Join(dir, tt.cwd))
			t.Setenv("PLUMBER_CONFIG", tt.envPath)
			got, err := New().Find(tt.flag)
			require.NoError(t, err)
			assert.Equal(t, tt.want.path, got)
		})
	}
}
