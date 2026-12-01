package mise

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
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

func TestScan(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		// lockedDirs are made unreadable after the files are written.
		lockedDirs []string
		want       *ir.MiseScan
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
			want: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:     "mise.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
				}},
				UnreadableFiles: []string{"mise.lock"},
			},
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
			name: "env, .config and conf.d configs pair with their lockfiles, local files are skipped",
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
					Path:     "mise.ci.toml",
					Lockfile: ir.MiseLockfile{Path: "mise.ci.lock"},
					Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
				},
			}},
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
			want: &ir.MiseScan{UnreadableFiles: []string{"mise.toml"}},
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, tc.files)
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
			got := Scan(root)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Scan =\n%#v\nwant\n%#v", got, tc.want)
			}
		})
	}
}
