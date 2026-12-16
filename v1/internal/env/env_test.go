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
			env:  map[string]string{"PLUMBER_LOG_LEVEL": "debug", "PLUMBER_CONFIG": "custom.yaml", "PLUMBER_VERSION": "2.0", "PLUMBER_ANALYZE_MIN_SCORE": "C", "PLUMBER_ANALYZE_REF": "x"},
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
	static := write("static.yaml", "version: \"3.0\"\nanalyze:\n  min_score: 90\n")
	letter := write("letter.yaml", "version: \"3.0\"\nanalyze:\n  min_score: 71\n")
	badScore := write("bad.yaml", "version: \"3.0\"\nanalyze:\n  min_score: Z\n")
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
		env         map[string]string
		args        []string
		first       *LoaderOptions
		cwd         string
		defaultFile string
		want        want
	}{
		{
			name:        "PLUMBER_CONFIG is ignored",
			env:         map[string]string{"PLUMBER_CONFIG": "missing.yaml"},
			defaultFile: "version: \"3.0\"\ngitlab:\n  container:\n    enabled: false\n",
			want:        want{change: func(c *config.Config) { c.Gitlab.Container.Enabled = false }, file: filepath.Join(dir, config.DefaultFile)},
		},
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
		{name: "file only", opts: LoaderOptions{Config: static}, want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(90)) }, file: static}},
		{
			name: "variable ignored",
			opts: LoaderOptions{Config: letter},
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "C"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(71)) }, file: letter},
		},
		{
			name: "flag over the file",
			opts: LoaderOptions{Config: static},
			args: []string{"--min-score", "40"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(40)) }, file: static},
		},
		{
			name: "empty flag",
			opts: LoaderOptions{Config: letter},
			args: []string{"--min-score", ""},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(71)) }, file: letter},
		},
		{
			name: "flag with no file",
			args: []string{"--min-score", "90"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(90)) }},
		},
		{name: "bad flag", args: []string{"--min-score", "Z"}, want: want{error: `--min-score: "Z" is not a number from 0 to 100`}},
		{name: "grade flag", args: []string{"--min-score", "B"}, want: want{error: `--min-score: "B" is a grade: give points, B starts at 71`}},
		{name: "bad file value", opts: LoaderOptions{Config: badScore}, want: want{error: `read bad.yaml: decode the configuration: `}},
		{
			name: "flag over a bad file value",
			opts: LoaderOptions{Config: badScore},
			args: []string{"--min-score", "80"},
			want: want{change: func(c *config.Config) { c.Analyze.MinScore = new(config.MinScore(80)) }, file: badScore},
		},
		{name: "bad flag and bad file value", opts: LoaderOptions{Config: badScore}, args: []string{"--min-score", "Z"}, want: want{error: `--min-score: "Z" is not a number from 0 to 100`}},
		{name: "flag and a bad file key", opts: LoaderOptions{Config: wrongType}, args: []string{"--min-score", "80"}, want: want{error: "read type.yaml: decode the configuration: "}},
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
	e.BindFlag("analyze.min_score", flags.Lookup("min-score"))
	return e, flags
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
		cwd         string
		defaultFile bool
		want        want
	}{
		{name: "flag", flag: "a.yaml", want: want{path: "a.yaml"}},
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
			got, err := New().Find(tt.flag)
			require.NoError(t, err)
			assert.Equal(t, tt.want.path, got)
		})
	}
}

func TestInFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	path := filepath.Join(dir, "p.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"3.0\"\nGitLab:\n  container:\n    enabled: false\n"), 0o600))
	e := New()
	_, _, err := e.Load(LoaderOptions{Config: path})
	require.NoError(t, err)
	assert.True(t, e.InFile("gitlab"))
	assert.False(t, e.InFile("github"))
	assert.False(t, New().InFile("gitlab"))
}
