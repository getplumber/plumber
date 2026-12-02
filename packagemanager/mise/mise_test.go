package mise

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/repofs"
)

// lockV5 is a format 5 mise.lock locking node "24" for two platforms, one
// of them without checksum.
const lockV5 = `lockfile_version = 5

[[tools.node]]
version = "24.21.0"
backend = "core:node"
specifiers = ["24"]

[tools.node."platforms.linux-x64"]
checksum = "sha256:aa"
url = "https://nodejs.org/dist/v24.21.0/node-v24.21.0-linux-x64.tar.gz"

[tools.node."platforms.macos-arm64"]
url = "https://nodejs.org/dist/v24.21.0/node-v24.21.0-darwin-arm64.tar.gz"
provenance = { slsa = { url = "https://example.com/att" } }
`

var nodeLocked = &ir.MiseLockEntry{
	Version: "24.21.0",
	Backend: "core:node",
	Platforms: []ir.MiseLockPlatform{
		{Platform: "linux-x64", URL: "https://nodejs.org/dist/v24.21.0/node-v24.21.0-linux-x64.tar.gz", Checksum: "sha256:aa"},
		{Platform: "macos-arm64", URL: "https://nodejs.org/dist/v24.21.0/node-v24.21.0-darwin-arm64.tar.gz", Provenance: "slsa"},
	},
}

// diskSource serves a checkout as a remote repository: List lists every
// entry, Read reads files and link targets.
type diskSource struct {
	root string
}

func (d *diskSource) List(context.Context) ([]repofs.Entry, error) {
	var entries []repofs.Entry
	err := filepath.WalkDir(d.root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == d.root {
			return nil //nolint:nilerr // an unreadable directory lists nothing
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, d.root+string(filepath.Separator)))
		info, err := os.Lstat(p)
		if err != nil {
			return nil //nolint:nilerr // gone
		}
		switch {
		case e.IsDir():
			entries = append(entries, repofs.Entry{Path: rel, Mode: fs.ModeDir | 0o755})
		case info.Mode()&fs.ModeSymlink != 0:
			entries = append(entries, repofs.Entry{Path: rel, Mode: fs.ModeSymlink | 0o777})
		case info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0:
			entries = append(entries, repofs.Entry{Path: rel, Mode: 0o755})
		case info.Mode().IsRegular():
			entries = append(entries, repofs.Entry{Path: rel, Mode: 0o644})
		}
		return nil
	})
	return entries, err
}

func (d *diskSource) Read(_ context.Context, paths []string) (map[string]repofs.Blob, error) {
	out := map[string]repofs.Blob{}
	for _, rel := range paths {
		p := filepath.Join(d.root, filepath.FromSlash(rel))
		if target, err := os.Readlink(p); err == nil {
			out[rel] = repofs.Blob{Data: []byte(filepath.ToSlash(target))}
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			out[rel] = repofs.Blob{Err: err}
			continue
		}
		out[rel] = repofs.Blob{Data: data}
	}
	return out, nil
}

// scanRemote scans the checkout at root the way a remote run does: one
// listing, the Wanted files fetched up front, the rest in rounds.
func scanRemote(t *testing.T, root string, opts Options) (*ir.MiseScan, error) {
	t.Helper()
	ctx := context.Background()
	src := &diskSource{root: root}
	entries, err := src.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := repofs.New(entries)
	if err := f.Fetch(ctx, src, f.Paths(opts.Wanted)); err != nil {
		t.Fatal(err)
	}
	return repofs.Rounds(ctx, f, src, repofs.MaxRounds, func(f *repofs.FS) (*ir.MiseScan, error) { return Scan(f, opts) })
}

// scanBoth runs Scan on the checkout, and again as a remote read unless
// remote is false (a case only a checkout has: an unreadable directory,
// a device), and fails when the two differ.
func scanBoth(t *testing.T, root string, opts Options, remote bool) (*ir.MiseScan, error) {
	t.Helper()
	got, err := Scan(DirFS(root), opts)
	if !remote {
		return got, err
	}
	rgot, rerr := scanRemote(t, root, opts)
	if !reflect.DeepEqual(readErrPaths(err), readErrPaths(rerr)) || (err == nil) != (rerr == nil) {
		t.Errorf("remote scan error = %v, local = %v", rerr, err)
	} else if !reflect.DeepEqual(got, rgot) {
		t.Errorf("remote scan =\n%#v\nlocal\n%#v", rgot, got)
	}
	return got, err
}

func readErrPaths(err error) []string {
	re, ok := errors.AsType[*ReadError](err)
	if !ok {
		return nil
	}
	var out []string
	for _, f := range re.Files {
		out = append(out, f.Path)
	}
	return out
}

func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// mergedT is github:o/t 1.0.0 locked for two platforms by two entries.
var mergedT = &ir.MiseLockEntry{Version: "1.0.0", Backend: "github:o/t", Platforms: []ir.MiseLockPlatform{
	{Platform: "linux-x64", URL: "https://example.com/t", Checksum: "sha256:aa"},
	{Platform: "macos-arm64", URL: "https://example.com/t-mac", Checksum: "sha256:bb"},
}}

func TestScan(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		// lockedDirs are made unreadable after the files are written.
		lockedDirs []string
		// symlinks maps a repository path to the target of a symlink
		// created there after the files are written.
		symlinks map[string]string
		opts     Options
		want     *ir.MiseScan
		// wantErr lists the paths the *ReadError names, in order.
		wantErr []string
		// noLockfiles scans without Options.Lockfiles (the versions
		// check alone); every other case reads lockfiles.
		noLockfiles bool
	}{
		{
			name:  "no mise files",
			files: map[string]string{"README.md": "hi", ".tool-versions": "node 24\n"},
			want:  &ir.MiseScan{},
		},
		{
			name: "a locked tool is matched through its specifiers",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.lock": lockV5,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
			}}},
		},
		{
			name: "a request no specifier names is not locked",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"22\"\n",
				"mise.lock": lockV5,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Request: "22"}},
			}}},
		},
		{
			name: "a missing lockfile, lockfile = false, arrays, tables, options and templates",
			files: map[string]string{
				"mise.toml": `[settings]
lockfile = false

[tools]
python = ["3.13", "3.12"]
"aqua:jqlang/jq" = { version = "1.7.1" }
"ubi:org/tool[exe=tool]" = "2"
go = "{{ env.GO_VERSION }}"
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:             "mise.toml",
				Lockfile:         ir.MiseLockfile{Path: "mise.lock"},
				LockfileDisabled: true,
				Tools: []ir.MiseTool{
					{Name: "aqua:jqlang/jq", Request: "1.7.1"},
					{Name: "go", Request: "{{ env.GO_VERSION }}", Unreadable: "the version is a template, which Plumber cannot resolve without running mise"},
					{Name: "python", Request: "3.13"},
					{Name: "python", Request: "3.12"},
					{Name: "ubi:org/tool", Request: "2"},
				},
			}}},
		},
		{
			name: "a format 0 lockfile has no specifiers to match",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.lock": "[tools.node]\nversion = \"24.21.0\"\nbackend = \"core:node\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
		},
		{
			name: "a committed lockfile that does not parse is unreadable, not absent",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.lock": "[tools\nnode = ",
			},
			wantErr: []string{"mise.lock"},
		},
		{
			// One root config is unreadable, but another readable root
			// config sets [monorepo] lockfile = true: that settles where
			// svc/ locks, so it pairs with the root lockfile as usual.
			name: "a readable root config with [monorepo] lockfile keeps the layout known next to an exempt unreadable one",
			files: map[string]string{
				"mise.toml":         "[tools]\nnode = \n",
				".config/mise.toml": "[monorepo]\nlockfile = true\n",
				"mise.lock":         lockV5,
				"svc/mise.toml":     "[tools]\nnode = \"24\"\n",
			},
			opts: Options{ExemptPaths: [][]string{{"mise.toml"}}},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{
					{Path: ".config/mise.toml", Lockfile: ir.MiseLockfile{Path: ".config/mise.lock"}},
					{
						Path:     "svc/mise.toml",
						Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
						Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
					},
				},
			},
		},
		{
			name: "config.toml in .config/mise, mise and .mise directories are configs",
			files: map[string]string{
				".config/mise/config.toml": "[tools]\nnode = \"24\"\n",
				"mise/config.toml":         "[tools]\nnode = \"24\"\n",
				".mise/config.toml":        "[tools]\nnode = \"24\"\n",
				"other/config.toml":        "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: ".config/mise/config.toml", Lockfile: ir.MiseLockfile{Path: ".config/mise/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: ".mise/config.toml", Lockfile: ir.MiseLockfile{Path: ".mise/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: "mise/config.toml", Lockfile: ir.MiseLockfile{Path: "mise/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
			}},
		},
		{
			name: "a tool table without a version is unreadable",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = { os = [\"linux\"] }\n",
				"mise.lock": lockV5,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Unreadable: "the tool has no version"}},
			}}},
		},
		{
			// A valid TOML comment one byte over the cap: only the size
			// makes it unreadable.
			name: "a mise file over the size cap is unreadable",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.lock": "#" + strings.Repeat("x", maxFileBytes),
			},
			wantErr: []string{"mise.lock"},
		},
		{
			// The root config may set [monorepo] lockfile = true, so where
			// svc/ locks is unknown; the root's own tools are unknown too,
			// so the root .tool-versions is not judged.
			name: "an exempt unreadable root config leaves subproject lockfiles unknown and its .tool-versions unjudged",
			files: map[string]string{
				"mise.toml":      "[monorepo]\nlockfile = true\n[tools]\nnode = \n",
				"mise.lock":      lockV5,
				".tool-versions": "node 24\n",
				"svc/mise.toml":  "[tools]\ngo = \"1.25\"\n",
			},
			opts: Options{ExemptPaths: [][]string{{"mise.toml"}}, ToolVersions: true},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:            "svc/mise.toml",
					Lockfile:        ir.MiseLockfile{Path: "svc/mise.lock"},
					LockfileUnknown: true,
					Tools:           []ir.MiseTool{{Name: "go", Request: "1.25"}},
				}},
			},
		},
		{
			// /dev/zero reports a Stat size of 0 and never ends: following
			// the link would read until the process runs out of memory.
			name:     "a lockfile symlinked to a device is unreadable, never followed",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			symlinks: map[string]string{"mise.lock": "/dev/zero"},
			wantErr:  []string{"mise.lock"},
		},
		{
			name:     "a config and a lockfile symlinked inside the repository are followed",
			files:    map[string]string{"shared/tools.toml": "[tools]\nnode = \"24\"\n", "shared/tools.lock": lockV5},
			symlinks: map[string]string{"mise.toml": "shared/tools.toml", "mise.lock": "shared/tools.lock"},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
			}}},
		},
		{
			name:     "a config symlinked outside the repository is unreadable",
			files:    map[string]string{"mise.lock": lockV5},
			symlinks: map[string]string{"mise.toml": "/etc/hosts"},
			wantErr:  []string{"mise.toml"},
		},
		{
			name:     "a .tool-versions symlinked outside the repository is unreadable",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n", "mise.lock": lockV5},
			symlinks: map[string]string{".tool-versions": "/etc/hosts"},
			opts:     Options{ToolVersions: true},
			wantErr:  []string{".tool-versions"},
		},
		{
			name:     "a broken lockfile symlink is unreadable, not a missing lockfile",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			symlinks: map[string]string{"mise.lock": "does-not-exist.lock"},
			wantErr:  []string{"mise.lock"},
		},
		{
			name:     "a lockfile symlinked to a regular file outside the repository is not read",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			symlinks: map[string]string{"mise.lock": "/etc/hosts"},
			wantErr:  []string{"mise.lock"},
		},
		{
			name: "an unquoted numeric version is unreadable, as mise rejects it",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = 24\npython = 3.12\n",
				"mise.lock": lockV5,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools: []ir.MiseTool{
					{Name: "node", Request: "24", Unreadable: "the version is not a quoted string, which mise rejects"},
					{Name: "python", Request: "3.12", Unreadable: "the version is not a quoted string, which mise rejects"},
				},
			}}},
		},
		{
			name: "a platform locked with url_api only uses it as the download URL",
			files: map[string]string{
				"mise.toml": "[tools]\nage = \"1.3.2\"\n",
				"mise.lock": `lockfile_version = 5

[[tools.age]]
version = "1.3.2"
backend = "aqua:FiloSottile/age"
specifiers = ["1.3.2"]

[tools.age."platforms.linux-x64"]
url_api = "https://api.github.com/repos/FiloSottile/age/releases/assets/535541903"
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools: []ir.MiseTool{{Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2",
					Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{
						{Platform: "linux-x64", URL: "https://api.github.com/repos/FiloSottile/age/releases/assets/535541903"},
					},
				}}},
			}}},
		},
		{
			name: "provenance written as a string is read as its kind",
			files: map[string]string{
				"mise.toml": "[tools]\nage = \"1.3.2\"\n",
				"mise.lock": `lockfile_version = 5

[[tools.age]]
version = "1.3.2"
backend = "aqua:FiloSottile/age"
specifiers = ["1.3.2"]

[tools.age."platforms.linux-x64"]
checksum = "sha256:cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"
url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz"
provenance = "github-attestations"
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools: []ir.MiseTool{{Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2",
					Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{{
						Platform:   "linux-x64",
						URL:        "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz",
						Checksum:   "sha256:cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10",
						Provenance: "github-attestations",
					}},
				}}},
			}}},
		},
		{
			name: "a provenance table with several kinds is read as its kinds, sorted and comma-joined",
			files: map[string]string{
				"mise.toml": "[tools]\nage = \"1.3.2\"\n",
				"mise.lock": `lockfile_version = 5

[[tools.age]]
version = "1.3.2"
backend = "aqua:FiloSottile/age"
specifiers = ["1.3.2"]

[tools.age."platforms.linux-x64"]
checksum = "sha256:cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"
url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz"
provenance = { slsa = { url = "https://example.com/att" }, github-attestations = { url = "https://example.com/gh" } }
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools: []ir.MiseTool{{Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2",
					Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{{
						Platform:   "linux-x64",
						URL:        "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz",
						Checksum:   "sha256:cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10",
						Provenance: "github-attestations,slsa",
					}},
				}}},
			}}},
		},
		{
			name: "platforms written as nested tables are read like the quoted form",
			files: map[string]string{
				"mise.toml": "[tools]\nage = \"1.3.2\"\n",
				"mise.lock": `lockfile_version = 5

[[tools.age]]
version = "1.3.2"
backend = "aqua:FiloSottile/age"
specifiers = ["1.3.2"]

[tools.age.platforms.macos-arm64]
checksum = "sha256:aa"
url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-darwin-arm64.tar.gz"

[tools.age.platforms.linux-x64]
checksum = "sha256:bb"
url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz"
provenance = "github-attestations"
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools: []ir.MiseTool{{Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2",
					Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{
						{Platform: "linux-x64", URL: "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-amd64.tar.gz", Checksum: "sha256:bb", Provenance: "github-attestations"},
						{Platform: "macos-arm64", URL: "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-darwin-arm64.tar.gz", Checksum: "sha256:aa"},
					},
				}}},
			}}},
		},
		{
			name: "env, .config and conf.d configs pair with their lockfiles, tracked local files are kept and listed",
			files: map[string]string{
				"mise.ci.toml":                     "[tools]\nnode = \"24\"\n",
				"mise.local.toml":                  "[tools]\nnode = \"24\"\n",
				".config/mise.toml":                "[tools]\nnode = \"24\"\n",
				".config/mise/conf.d/extra.toml":   "[tools]\nnode = \"24\"\n",
				".config/mise/conf.d/x.local.toml": "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{
					Path:     ".config/mise.toml",
					Lockfile: ir.MiseLockfile{Path: ".config/mise.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
				},
				{
					Path:     ".config/mise/conf.d/extra.toml",
					Lockfile: ir.MiseLockfile{Path: ".config/mise/mise.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
				},
				{
					Path:     ".config/mise/conf.d/x.local.toml",
					Lockfile: ir.MiseLockfile{Path: ".config/mise/mise.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
					Local:    true,
				},
				{
					Path:     "mise.ci.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.ci.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
				},
				{
					Path:     "mise.local.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.local.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
					Local:    true,
				},
			},
				LocalConfigs: []string{".config/mise/conf.d/x.local.toml", "mise.local.toml"},
			},
		},
		{
			name: "every mise local config name is listed, other .local.toml files and exempt paths are not",
			files: map[string]string{
				"mise.dev.local.toml":                "",
				".mise.local.toml":                   "",
				"svc/.config/mise/config.local.toml": "",
				"svc/mise/config.ci.local.toml":      "",
				"tools/settings.local.toml":          "",
				"examples/mise.local.toml":           "",
				"svc/mise/conf.d/extra.local.toml":   "",
			},
			opts: Options{ExemptPaths: [][]string{{"examples/**"}}},
			want: &ir.MiseScan{
				// The policies apply exemptPaths to Configs; LocalConfigs
				// is filtered here.
				Configs: []ir.MiseConfig{
					{Path: ".mise.local.toml", Lockfile: ir.MiseLockfile{Path: "mise.local.lock"}, Local: true},
					{Path: "examples/mise.local.toml", Lockfile: ir.MiseLockfile{Path: "examples/mise.local.lock"}, Local: true},
					{Path: "svc/.config/mise/config.local.toml", Lockfile: ir.MiseLockfile{Path: "svc/.config/mise/mise.local.lock"}, Local: true},
					{Path: "svc/mise/conf.d/extra.local.toml", Lockfile: ir.MiseLockfile{Path: "svc/mise/mise.lock"}, Local: true},
				},
				LocalConfigs: []string{
					".mise.local.toml",
					"mise.dev.local.toml",
					"svc/.config/mise/config.local.toml",
					"svc/mise/conf.d/extra.local.toml",
					"svc/mise/config.ci.local.toml",
				}},
		},
		{
			// A personal mise.local.toml on a developer's machine: git does
			// not track it, so it is neither read (a broken one does not
			// stop the run) nor listed.
			name: "a local config git does not track is neither read nor listed",
			files: map[string]string{
				"mise.toml":           "[tools]\n",
				"mise.local.toml":     "[tools",
				"mise.dev.local.toml": "",
				"svc/mise.local.toml": "[tools]\nnode = \"24\"\n",
			},
			opts: Options{Tracked: func(paths []string) []string {
				var out []string
				for _, p := range paths {
					if strings.HasPrefix(p, "svc/") {
						out = append(out, p)
					}
				}
				return out
			}},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{
					{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}},
					{Path: "svc/mise.local.toml", Lockfile: ir.MiseLockfile{Path: "svc/mise.local.lock"}, Local: true, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				},
				LocalConfigs: []string{"svc/mise.local.toml"},
			},
		},
		{
			name: "subproject configs pair with the root lockfile in monorepo lockfile mode",
			files: map[string]string{
				"mise.toml":              "monorepo_root = true\n\n[monorepo]\nlockfile = true\n",
				"mise.lock":              lockV5,
				"packages/api/mise.toml": "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5}},
				{
					Path:     "packages/api/mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
				},
			}},
		},
		{
			// A local file is personal: it does not pick the layout for
			// the whole repository.
			name: "[monorepo] lockfile in a root local config does not pair subprojects with the root lockfile",
			files: map[string]string{
				"mise.local.toml": "[monorepo]\nlockfile = true\n",
				"mise.lock":       lockV5,
				"svc/mise.toml":   "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{
					{Path: "mise.local.toml", Lockfile: ir.MiseLockfile{Path: "mise.local.lock"}, Local: true},
					{Path: "svc/mise.toml", Lockfile: ir.MiseLockfile{Path: "svc/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				},
				LocalConfigs: []string{"mise.local.toml"},
			},
		},
		{
			name: "vendored, hidden and node_modules directories are skipped",
			files: map[string]string{
				"node_modules/x/mise.toml": "[tools]\nnode = \"24\"\n",
				"vendor/y/mise.toml":       "[tools]\nnode = \"24\"\n",
				".github/mise.toml":        "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{},
		},
		{
			name: "tools only in .tool-versions are listed when the repository uses mise",
			files: map[string]string{
				"mise.toml":      "[tools]\nnode = \"24\"\n",
				"mise.lock":      lockV5,
				".tool-versions": "# pinned\nnode 24\npython 3.13 3.12\n",
			},
			opts: Options{ToolVersions: true},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:     "mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
				}},
				ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "python"}},
			},
		},
		{
			name: "a file that does not parse is listed as unreadable",
			files: map[string]string{
				"mise.toml": "[tools\nnode = ",
			},
			wantErr: []string{"mise.toml"},
		},
		{
			name: "an unreadable directory does not make the scan incomplete",
			files: map[string]string{
				"mise.toml":         "[tools]\nnode = \"24\"\n",
				"mise.lock":         lockV5,
				"pgdata/PG_VERSION": "16\n",
			},
			lockedDirs: []string{"pgdata"},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:     "mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
				}},
			},
		},
		{
			name: ".tool-versions is not read when the lockfile check is off",
			files: map[string]string{
				"mise.toml":          "[tools]\nnode = \"24\"\n",
				"mise.lock":          lockV5,
				"svc/.tool-versions": "python 3.13\n",
			},
			symlinks: map[string]string{".tool-versions": "/etc/hosts"},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
			}}},
		},
		{
			// mise opens .mise/config.toml through the link; the hidden
			// target is skipped by the walk, so only the link shows it.
			name:     "a mise directory symlinked to a hidden directory is read under the link",
			files:    map[string]string{".hidden/config.toml": "[tools]\nnode = \"24\"\n"},
			symlinks: map[string]string{".mise": ".hidden"},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     ".mise/config.toml",
				Lockfile: ir.MiseLockfile{Path: ".mise/mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
		},
		{
			name:     "a directory symlink loop is walked once",
			files:    map[string]string{"svc/mise.toml": "[tools]\nnode = \"24\"\n"},
			symlinks: map[string]string{"svc/up": "..", "loop": "."},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "svc/mise.toml",
				Lockfile: ir.MiseLockfile{Path: "svc/mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
		},
		{
			name:     "a mise directory symlinked outside the repository fails the scan",
			files:    map[string]string{"mise.toml": "[tools]\n", "mise.lock": lockV5},
			symlinks: map[string]string{".mise": "/etc"},
			wantErr:  []string{".mise"},
		},
		{
			name:     "another directory symlinked outside the repository is ignored",
			files:    map[string]string{"mise.toml": "[tools]\n", "mise.lock": lockV5},
			symlinks: map[string]string{"data": "/etc"},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
			}}},
		},
		{
			name:     "a symlink named like a skipped directory is not followed",
			files:    map[string]string{"deps/x/mise.toml": "[tools\n"},
			symlinks: map[string]string{"vendor": "deps", "node_modules": "deps"},
			wantErr:  []string{"deps/x/mise.toml"},
		},
		{
			name: "asdf names in .tool-versions match the mise tool they stand for",
			files: map[string]string{
				"mise.toml":      "[tools]\nnode = \"24\"\ngo = \"1.25\"\n",
				".tool-versions": "nodejs 24\ngolang 1.25\nshellcheck 0.10.0\n",
			},
			opts: Options{ToolVersions: true},
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:     "mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock"},
					Tools:    []ir.MiseTool{{Name: "go", Request: "1.25"}, {Name: "node", Request: "24"}},
				}},
				ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "shellcheck"}},
			},
		},
		{
			// Checked with mise 2026.11.16: `mise settings get lockfile`
			// in a subdirectory gives the closest config's value.
			name: "a subproject inherits lockfile = false from a parent config unless it sets it back",
			files: map[string]string{
				"mise.toml":       "[settings]\nlockfile = false\n",
				"svc/mise.toml":   "[tools]\nnode = \"24\"\n",
				"api/mise.toml":   "[settings]\nlockfile = true\n[tools]\nnode = \"24\"\n",
				"api/x/mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.ci.toml":    "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: "api/mise.toml", Lockfile: ir.MiseLockfile{Path: "api/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: "api/x/mise.toml", Lockfile: ir.MiseLockfile{Path: "api/x/mise.lock"}, Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: "mise.ci.toml", Lockfile: ir.MiseLockfile{Path: "mise.ci.lock"}, LockfileDisabled: true, LockfileDisabledBy: "mise.toml", Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}, LockfileDisabled: true},
				{Path: "svc/mise.toml", Lockfile: ir.MiseLockfile{Path: "svc/mise.lock"}, LockfileDisabled: true, LockfileDisabledBy: "mise.toml", Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
			}},
		},
		{
			// a/ reads true then false, b/ reads false then true: false
			// wins either way, so a subproject of each inherits it.
			name: "lockfile = false wins when two configs of one directory disagree",
			files: map[string]string{
				"a/.config/mise/config.toml": "[settings]\nlockfile = true\n",
				"a/mise.toml":                "[settings]\nlockfile = false\n",
				"a/x/mise.toml":              "[tools]\nnode = \"24\"\n",
				"b/.config/mise/config.toml": "[settings]\nlockfile = false\n",
				"b/mise.toml":                "[settings]\nlockfile = true\n",
				"b/x/mise.toml":              "[tools]\nnode = \"24\"\n",
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: "a/.config/mise/config.toml", Lockfile: ir.MiseLockfile{Path: "a/.config/mise/mise.lock"}},
				{Path: "a/mise.toml", Lockfile: ir.MiseLockfile{Path: "a/mise.lock"}, LockfileDisabled: true},
				{Path: "a/x/mise.toml", Lockfile: ir.MiseLockfile{Path: "a/x/mise.lock"}, LockfileDisabled: true, LockfileDisabledBy: "a/mise.toml", Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
				{Path: "b/.config/mise/config.toml", Lockfile: ir.MiseLockfile{Path: "b/.config/mise/mise.lock"}, LockfileDisabled: true},
				{Path: "b/mise.toml", Lockfile: ir.MiseLockfile{Path: "b/mise.lock"}},
				{Path: "b/x/mise.toml", Lockfile: ir.MiseLockfile{Path: "b/x/mise.lock"}, LockfileDisabled: true, LockfileDisabledBy: "b/.config/mise/config.toml", Tools: []ir.MiseTool{{Name: "node", Request: "24"}}},
			}},
		},
		{
			name: "a file exempt for one configuration only still fails the scan",
			files: map[string]string{
				"mise.toml":              "[tools]\n",
				"examples/bad/mise.toml": "[tools",
			},
			opts:    Options{ExemptPaths: [][]string{{"examples/**"}, {}}},
			wantErr: []string{"examples/bad/mise.toml"},
		},
		{
			name: "a file every configuration exempts does not fail the scan",
			files: map[string]string{
				"mise.toml":              "[tools]\n",
				"examples/bad/mise.toml": "[tools",
			},
			opts: Options{ExemptPaths: [][]string{{"examples/**"}, {"examples/bad/*"}}},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}}}},
		},
		{
			name: "without Lockfiles no lockfile is read, so an unreadable one does not fail the scan",
			files: map[string]string{
				"mise.toml": "[tools]\nnode = \"24\"\n",
				"mise.lock": "[tools",
			},
			noLockfiles: true,
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
		},
		{
			name: "every unreadable file is listed in one error",
			files: map[string]string{
				"mise.toml":     "[tools\nnode = ",
				"svc/mise.toml": "[tools]\nnode = \"24\"\n",
				"svc/mise.lock": "[tools",
			},
			wantErr: []string{"mise.toml", "svc/mise.lock"},
		},
		{
			name: "an unreadable file under exemptPaths does not fail the scan",
			files: map[string]string{
				"mise.toml":              "[tools]\nnode = \"24\"\n",
				"mise.lock":              lockV5,
				"examples/bad/mise.toml": "[tools",
			},
			opts: Options{ExemptPaths: [][]string{{"examples/**"}}},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24", Locked: nodeLocked}},
			}}},
		},
		{
			// svc/ locks into the root lockfile, which is exempt: the
			// checked subproject still needs it, so it is reported.
			name: "an exempt lockfile a checked config pairs with still fails the scan",
			files: map[string]string{
				"mise.toml":     "[monorepo]\nlockfile = true\n",
				"mise.lock":     "[tools",
				"svc/mise.toml": "[tools]\nnode = \"24\"\n",
			},
			opts:    Options{ExemptPaths: [][]string{{"mise.toml", "mise.lock"}}},
			wantErr: []string{"mise.lock"},
		},
		{
			name: "lock entries split per platform are merged and sorted, for every config sharing the lockfile",
			files: map[string]string{
				"mise.toml":  "[tools.\"github:o/t\"]\nversion = \"1\"\nplatforms.linux-x64.url = \"https://example.com/t\"\n",
				".mise.toml": "[tools]\n\"github:o/t\" = \"1\"\n",
				"mise.lock": `lockfile_version = 5

[[tools."github:o/t"]]
version = "1.0.0"
backend = "github:o/t"
specifiers = ["1"]

[tools."github:o/t"."platforms.macos-arm64"]
checksum = "sha256:bb"
url = "https://example.com/t-mac"

[[tools."github:o/t"]]
version = "1.0.0"
backend = "github:o/t"
specifiers = ["1"]

[tools."github:o/t".options]
url = "https://example.com/t"

[tools."github:o/t"."platforms.linux-x64"]
checksum = "sha256:aa"
url = "https://example.com/t"
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{
				{
					Path:     ".mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
					Tools:    []ir.MiseTool{{Name: "github:o/t", Request: "1", Locked: mergedT}},
				},
				{
					Path:     "mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
					Tools: []ir.MiseTool{{
						Name: "github:o/t", Request: "1", Locked: mergedT,
						SourceOptions: []ir.MiseToolOption{{Name: "platforms.linux-x64.url", Value: "https://example.com/t"}},
					}},
				},
			}},
		},
		{
			name: "source options in every form; of the settings, only url_replacements is kept",
			files: map[string]string{
				"mise.toml": `[settings]
lockfile = false
aqua.registries = ["https://github.com/my-org/aqua-registry", "registry.yaml"]
aqua.registry_url = "https://example.com/old"
node.mirror_url = "https://node-mirror.example.com/"
go.download_mirror = "https://go-mirror.example.com"
pypi.registry_url = "https://pypi.example.com/{}/json"
dotnet.registry_url = "https://nuget.example.com/v3/index.json"
ruby.precompiled_url = "my-org/ruby"
experimental = true
"conda.channel" = "my-channel"
go.repo = "https://example.com/go"
pipx.registry_url = "https://pipx.example.com/{}/json"
python.pyenv_repo = "https://example.com/pyenv"
ruby.ruby_build_repo = "https://example.com/ruby-build"
ruby.ruby_install_repo = "https://example.com/ruby-install"

[settings.url_replacements]
"https://releases.hashicorp.com/" = "https://hashicorp-mirror.example.com/"
"https://github.com/" = "https://gh-mirror.example.com/"

[plugins]
mytool = "https://github.com/someone/asdf-mytool"

[env]
GOPROXY = "https://goproxy.example.com"
PIP_INDEX_URL = "https://pypi.example.com/simple"
UNRELATED = "x"

[tools]
"github:cli/cli" = { version = "2.60.0", api_url = "https://ghe.example.com/api/v3", asset_pattern = "gh_*" }
"github:org/a[api_url=https://ghe.example.com/api/v3,exe=a]" = "1"
"http:b" = { version = "1", url = "https://example.com/b-{{ version }}.tgz" }
"http:d" = [{ version = "1", url = "https://a/x" }, { version = "2", url = "https://a/y" }]
"pipx:black" = { version = "24", registry_url = "https://r.example.com", uvx_args = "--index-url https://u.example.com", pipx_args = "--pip-args=--index-url=https://p.example.com", indexes = [{ name = "x", url = "https://idx.example.com/simple" }], install_env = { PIP_INDEX_URL = "https://env.example.com/simple", UV_EXTRA_INDEX_URL = "https://uv-extra.example.com/simple", "NPM_CONFIG_@acme:registry" = "https://npm.example.com", CFLAGS = "-O2" } }
"pipx:poetry" = { version = "1.8", pipx_args = "--include-deps --system-site-packages", uvx_args = "--prerelease=allow" }

[tools."github:org/c"]
version = "3"
platforms.linux-x64.url = "https://example.com/c-linux"
"platforms.macos-arm64" = { url = "https://example.com/c-mac" }
`,
			},
			want: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:             "mise.toml",
				Lockfile:         ir.MiseLockfile{Path: "mise.lock"},
				LockfileDisabled: true,
				Tools: []ir.MiseTool{
					{Name: "github:cli/cli", Request: "2.60.0", SourceOptions: []ir.MiseToolOption{{Name: "api_url", Value: "https://ghe.example.com/api/v3"}}},
					{Name: "github:org/a", Request: "1", SourceOptions: []ir.MiseToolOption{{Name: "api_url", Value: "https://ghe.example.com/api/v3"}}},
					{Name: "github:org/c", Request: "3", SourceOptions: []ir.MiseToolOption{
						{Name: "platforms.linux-x64.url", Value: "https://example.com/c-linux"},
						{Name: "platforms.macos-arm64.url", Value: "https://example.com/c-mac"},
					}},
					{Name: "http:b", Request: "1", SourceOptions: []ir.MiseToolOption{{Name: "url", Value: "https://example.com/b-{{ version }}.tgz"}}},
					{Name: "http:d", Request: "1", SourceOptions: []ir.MiseToolOption{{Name: "url", Value: "https://a/x"}}},
					{Name: "http:d", Request: "2", SourceOptions: []ir.MiseToolOption{{Name: "url", Value: "https://a/y"}}},
					{Name: "pipx:black", Request: "24", SourceOptions: []ir.MiseToolOption{
						{Name: "indexes", Value: "https://idx.example.com/simple"},
						{Name: "install_env.NPM_CONFIG_@acme:registry", Value: "https://npm.example.com"},
						{Name: "install_env.PIP_INDEX_URL", Value: "https://env.example.com/simple"},
						{Name: "install_env.UV_EXTRA_INDEX_URL", Value: "https://uv-extra.example.com/simple"},
						{Name: "pipx_args", Value: "https://p.example.com"},
						{Name: "registry_url", Value: "https://r.example.com"},
						{Name: "uvx_args", Value: "https://u.example.com"},
					}},
					{Name: "pipx:poetry", Request: "1.8"},
				},
				SourceSettings: []ir.MiseSetting{
					{Name: "url_replacements", Value: "https://gh-mirror.example.com/"},
					{Name: "url_replacements", Value: "https://hashicorp-mirror.example.com/"},
				},
			}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, tc.files)
			for rel, target := range tc.symlinks {
				if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(rel))); err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range tc.lockedDirs {
				if os.Geteuid() == 0 {
					t.Skip("root reads any directory")
				}
				p := filepath.Join(root, d)
				if err := os.Chmod(p, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
			}
			opts := tc.opts
			if !tc.noLockfiles {
				opts.Lockfiles = true
			}
			got, err := scanBoth(t, root, opts, len(tc.lockedDirs) == 0)
			var gotErr []string
			if re, ok := errors.AsType[*ReadError](err); ok {
				for _, f := range re.Files {
					if f.Reason == "" {
						t.Errorf("%s: empty reason", f.Path)
					}
					gotErr = append(gotErr, f.Path)
				}
			} else if err != nil {
				t.Fatalf("Scan error = %v, want a *ReadError or nil", err)
			}
			if !reflect.DeepEqual(gotErr, tc.wantErr) {
				t.Errorf("Scan unreadable files = %v, want %v", gotErr, tc.wantErr)
			}
			if tc.wantErr == nil && !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Scan =\n%#v\nwant\n%#v", got, tc.want)
			}
		})
	}
}

func TestArgURLs(t *testing.T) {
	cases := []struct {
		name string
		args string
		want []string
	}{
		{name: "no URL", args: "--include-deps --system-site-packages"},
		{name: "uv flag with equals", args: "--prerelease=allow"},
		{name: "pipx force is not find-links", args: "-f --include-deps"},
		{name: "index url with space", args: "--index-url https://a.example.com/simple", want: []string{"https://a.example.com/simple"}},
		{name: "index url with equals", args: "--index-url=https://a.example.com", want: []string{"https://a.example.com"}},
		{name: "nested in pip-args", args: "--pip-args=--index-url=https://p.example.com", want: []string{"https://p.example.com"}},
		{name: "quoted pip-args with short flag", args: "--pip-args '-i https://p.example.com --no-cache-dir'", want: []string{"https://p.example.com"}},
		{name: "value attached to a short flag", args: "--pip-args=-ihttps://evil.example/simple", want: []string{"https://evil.example/simple"}},
		{name: "abbreviated long flag", args: "--pip-args='--extra-index https://evil.example/simple'", want: []string{"https://evil.example/simple"}},
		{name: "force then index", args: "--force -i https://x.example.com", want: []string{"https://x.example.com"}},
		{name: "several URLs", args: "--extra-index-url https://b.example.com --default-index https://c.example.com --find-links https://d.example.com", want: []string{"https://b.example.com", "https://c.example.com", "https://d.example.com"}},
		{name: "uv named index", args: "--index internal=https://i.example.com/simple", want: []string{"https://i.example.com/simple"}},
		{name: "unknown scheme kept whole", args: "--index-url weird://host/simple", want: []string{"weird://host/simple"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := argURLs(tc.args)
			if !slices.Equal(got, tc.want) {
				t.Errorf("argURLs(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

func TestReadErrorError(t *testing.T) {
	cases := []struct {
		name string
		err  *ReadError
		want string
	}{
		{
			name: "one line per file under the exemptPaths hint",
			err: &ReadError{Files: []UnreadableFile{
				{Path: "mise.toml", Reason: "toml: expected character ]"},
				{Path: "svc/mise.lock", Reason: "larger than 2097152 bytes"},
			}},
			want: "cannot read the mise files below; fix them or list their paths in mise.exemptPaths:" +
				"\n  - mise.toml: toml: expected character ]" +
				"\n  - svc/mise.lock: larger than 2097152 bytes",
		},
		{
			name: "control characters in a path or reason are escaped",
			err: &ReadError{Files: []UnreadableFile{
				{Path: "mise.\n  - fake.toml: ok\x1b[2J.toml", Reason: "bad\rreason"},
			}},
			want: "cannot read the mise files below; fix them or list their paths in mise.exemptPaths:" +
				`
  - mise.\n  - fake.toml: ok\x1b[2J.toml: bad\rreason`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestScanErrors(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		opts    Options
		wantSub string
	}{
		{
			name:    "an invalid exemptPaths glob is a config error",
			opts:    Options{ExemptPaths: [][]string{{"["}}},
			wantSub: "mise.exemptPaths: invalid glob",
		},
		{
			name:    "the error names files by their repository path, not the host path",
			files:   map[string]string{"mise.toml": "[tools"},
			wantSub: "\n  - mise.toml: ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, tc.files)
			_, err := Scan(DirFS(root), tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Scan error = %v, want it to contain %q", err, tc.wantSub)
			}
			if strings.Contains(err.Error(), root) {
				t.Errorf("Scan error %q holds the host path %q", err, root)
			}
		})
	}
}

func TestOptionsWanted(t *testing.T) {
	all := Options{Lockfiles: true, ToolVersions: true, Tasks: true}
	none := Options{}
	link := fs.ModeSymlink | 0o777
	cases := []struct {
		path     string
		mode     fs.FileMode
		wantAll  bool
		wantNone bool
	}{
		{path: "mise.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: "svc/.mise.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: ".config/mise/config.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: ".config/mise/conf.d/a.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: "mise.local.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: "mise.dev.local.toml", mode: 0o644, wantAll: true, wantNone: true},
		{path: "mise.lock", mode: 0o644, wantAll: true},
		{path: "svc/mise.dev.lock", mode: 0o644, wantAll: true},
		{path: ".tool-versions", mode: 0o644, wantAll: true},
		{path: "svc/mise-tasks/build", mode: 0o755, wantAll: true},
		{path: ".mise/tasks/build", mode: 0o755, wantAll: true},
		{path: "link", mode: link, wantAll: true, wantNone: true},
		{path: "config.toml", mode: 0o644},
		{path: "README.md", mode: 0o644},
		{path: "svc", mode: fs.ModeDir | 0o755},
		{path: "node_modules/x/mise.toml", mode: 0o644},
		{path: "vendor/link", mode: link},
		{path: ".github/mise-tasks/x", mode: 0o755},
	}
	for _, tc := range cases {
		if got := all.Wanted(tc.path, tc.mode); got != tc.wantAll {
			t.Errorf("Wanted(%s) with every check = %v, want %v", tc.path, got, tc.wantAll)
		}
		if got := none.Wanted(tc.path, tc.mode); got != tc.wantNone {
			t.Errorf("Wanted(%s) with configs only = %v, want %v", tc.path, got, tc.wantNone)
		}
	}
}
