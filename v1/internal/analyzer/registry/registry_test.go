package registry

import (
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
	"github.com/getplumber/plumber/v1/internal/config"
)

func TestBuild(t *testing.T) {
	t.Parallel()
	type want struct {
		names     []string
		providers []string
		ciMarkers []string
	}
	tests := []struct {
		name string
		cfg  func() *config.Config
		want want
	}{
		{
			name: "the default configuration",
			cfg:  config.Default,
			want: want{names: []string{"github", "gitlab", "mise"}, providers: []string{"github", "gitlab", ""}, ciMarkers: []string{"/.gitlab-ci.yml"}},
		},
		{
			name: "each analyzer reads its own block",
			cfg: func() *config.Config {
				cfg := config.Default()
				cfg.Gitlab.CI.File = "ci/main.yml"
				return cfg
			},
			want: want{names: []string{"github", "gitlab", "mise"}, providers: []string{"github", "gitlab", ""}, ciMarkers: []string{"/ci/main.yml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var names, providers []string
			all := Build(tt.cfg())
			for _, a := range all {
				names = append(names, a.Name())
				providers = append(providers, a.Provider())
			}
			assert.Equal(t, tt.want.names, names)
			assert.Equal(t, tt.want.providers, providers)
			assert.Equal(t, tt.want.ciMarkers, all[1].Markers())
		})
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()
	got := Flags()
	assert.Equal(t, []analyzer.Flag{{
		Name:        "ci-file",
		Key:         "gitlab.ci.file",
		Usage:       "With --offline, the GitLab CI `file` to read (default: .gitlab-ci.yml)",
		OfflineOnly: "a remote run reads the CI file the GitLab project names",
	}}, got)
}

func turnOn(v reflect.Value) {
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		turnOn(v.Elem())
		return
	}
	if v.Kind() == reflect.Bool {
		v.SetBool(true)
		return
	}
	if v.Kind() != reflect.Struct {
		return
	}
	for _, field := range v.Fields() {
		if field.CanSet() {
			turnOn(field)
		}
	}
}

func TestBuildMatchesPolicies(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	turnOn(reflect.ValueOf(cfg))
	used := map[string]bool{}
	for _, a := range Build(cfg) {
		for _, c := range a.Controls() {
			for _, ck := range c.Checks {
				used[ck.Policy] = true
			}
		}
	}
	root := filepath.Join("..", "..", "policy", "policies")
	var policies []string
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && path.Base(p) == "policy.rego" {
			policies = append(policies, strings.ReplaceAll(path.Dir(p), "/", "."))
		}
		return err
	}))
	require.NotEmpty(t, policies)
	assert.ElementsMatch(t, policies, slices.Collect(maps.Keys(used)), "each check has a policy, and each policy a check")
}

func pathsBelow(t *testing.T, root string, groups []string, files bool) []string {
	t.Helper()
	var paths []string
	for _, group := range groups {
		entries, err := os.ReadDir(filepath.Join(root, group))
		require.NoError(t, err)
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() == files {
				continue
			}
			if files {
				stem, isGo := strings.CutSuffix(name, ".go")
				if !isGo || strings.HasSuffix(stem, "_test") || stem == path.Base(group) {
					continue
				}
				name = stem
			}
			paths = append(paths, group+"/"+name)
		}
	}
	return paths
}

func TestControlsHaveOnePath(t *testing.T) {
	t.Parallel()
	var listed, declared, groups, controls, packages []string
	for _, a := range Build(config.Default()) {
		for _, c := range a.Controls() {
			declared = append(declared, a.Name()+"."+c.Name)
		}
	}
	for _, c := range builtin.New("").Controls {
		listed = append(listed, c.Path())
		p := strings.ReplaceAll(c.Path(), ".", "/")
		groups = append(groups, path.Dir(p))
		controls = append(controls, p)
		packages = append(packages, strings.ReplaceAll(p, "_", ""))
	}
	slices.Sort(groups)
	groups = slices.Compact(groups)
	assert.ElementsMatch(t, listed, declared, "the analyzers declare the controls of the catalog")
	tests := []struct {
		name   string
		root   string
		files  bool
		shared []string
		want   []string
	}{
		{name: "settings", root: "../../config", files: true, want: controls},
		{name: "issues", root: "../../catalog", files: true, want: controls},
		{
			name:   "analyzers",
			root:   "..",
			shared: []string{"mise/document", "mise/misetest", "mise/model", "mise/need", "mise/policyinput"},
			want:   packages,
		},
		{
			name:   "policies",
			root:   "../../policy/policies",
			shared: []string{"github/workflow/steps", "mise/exempt", "mise/installs", "mise/pairing", "mise/request", "mise/tools"},
			want:   controls,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, slices.Concat(tt.want, tt.shared), pathsBelow(t, tt.root, groups, tt.files))
		})
	}
}

func TestPathChecks(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Mise.Enabled = true
	for _, a := range Build(cfg) {
		t.Run(a.Name(), func(t *testing.T) {
			t.Parallel()
			var on []string
			for _, c := range a.Controls() {
				for _, k := range c.Checks {
					on = append(on, c.Name+"."+k.Name)
				}
			}
			assert.NotEmpty(t, a.PathChecks(false))
			assert.Subset(t, on, a.PathChecks(false), "a check that starts a path exists and is on by default")
		})
	}
}

func TestPathChecksOfMise(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Mise.Enabled = true
	for _, a := range Build(cfg) {
		if a.Name() != "mise" {
			continue
		}
		var installs []string
		for _, c := range a.Controls() {
			for _, k := range c.Checks {
				text, err := os.ReadFile("../../policy/policies/" + strings.ReplaceAll(k.Policy, ".", "/") + "/policy.rego")
				require.NoError(t, err)
				if strings.Contains(string(text), `"installs"`) {
					installs = append(installs, c.Name+"."+k.Name)
				}
			}
		}
		assert.ElementsMatch(t, installs, a.PathChecks(false))
	}
}
