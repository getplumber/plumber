package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// main has no test: it only calls run and os.Exit, which would end the test
// binary. `make -C v1 golden-diff` runs it.

// writeFiles writes files, content by slash-separated path, under a new
// temporary directory and returns it.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return root
}

// errorContains returns an assertion that the error contains part.
func errorContains(part string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, part, msgAndArgs...)
	}
}

func testGoldens() (v0, v1 map[string]golden) {
	v0 = map[string]golden{
		"TestRoot/same":    {Command: "plumber help", Stdout: "help\n"},
		"TestRoot/changed": {Command: "plumber bogus", Exit: 2, Stderr: "Error: bogus\n"},
		"TestRoot/flag":    {Command: "plumber analyze --nope", Exit: 2, Stderr: "Error: nope\n"},
		"TestRoot/file":    {Command: "plumber out", Files: map[string]string{"a.json": "1"}},
		"TestOld/gone":     {Command: "plumber old"},
	}
	v1 = map[string]golden{
		"TestRoot/same":    {Command: "plumber help", Stdout: "help\n"},
		"TestRoot/changed": {Command: "plumber bogus", Exit: 1, Stderr: "\x1b[31mERR\x1b[0m bogus\n"},
		"TestRoot/flag":    {Command: "plumber version --nope", Exit: 1, Stderr: "ERR nope\n"},
		"TestRoot/file":    {Command: "plumber out", Files: map[string]string{"a.json": "2"}},
		"TestRoot/new":     {Command: "plumber version --short", Stdout: "dev"},
	}
	return v0, v1
}

func testNotes() map[string]string {
	return map[string]string{
		"TestRoot/changed": "Exit 1.",
		"TestRoot/flag":    "Other command.",
		"TestRoot/file":    "Other file.",
		"TestRoot/new":     "New row.",
	}
}

// without returns notes without the note of key.
func without(notes map[string]string, key string) map[string]string {
	notes = maps.Clone(notes)
	delete(notes, key)
	return notes
}

// with returns notes with one more note, for key.
func with(notes map[string]string, key string) map[string]string {
	notes = maps.Clone(notes)
	notes[key] = "Not a change."
	return notes
}

func TestRun(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	// dir has no golden file. bad has an invalid local golden, and e2eBad an
	// invalid e2e one, which needs <provider>/golden/<Test>/<row>.yaml.
	dir := t.TempDir()
	none := filepath.Join(dir, "none")
	bad := writeFiles(t, map[string]string{"x.yaml": "exit: [\n"})
	e2eBad := writeFiles(t, map[string]string{"github/golden/TestX/row.yaml": "exit: [\n"})
	type want struct {
		error assert.ErrorAssertionFunc
		// docs is the directory of the documents the run must write again,
		// byte for byte.
		docs string
	}
	tests := []struct {
		name string
		args []string // without -o and -e2e-o, unless the row sets them
		want want
	}{
		{
			// The committed documents are up to date with the golden files.
			name: "real golden files",
			args: []string{
				"-v0", filepath.Join(root, "test", "v0", "local", "testdata", "golden"),
				"-v1", filepath.Join(root, "test", "v1", "local", "testdata", "golden"),
				"-e2e-v0", filepath.Join(root, "test", "v0", "e2e", "testdata"),
				"-e2e-v1", filepath.Join(root, "test", "v1", "e2e", "testdata"),
			},
			want: want{error: assert.NoError, docs: filepath.Join(root, "docs")},
		},
		{name: "unknown flag", args: []string{"-nope"}, want: want{error: assert.Error}},
		{name: "missing v0 dir", args: []string{"-v0", none, "-v1", dir}, want: want{error: assert.Error}},
		{name: "missing v1 dir", args: []string{"-v0", dir, "-v1", none}, want: want{error: assert.Error}},
		{name: "invalid YAML", args: []string{"-v0", bad, "-v1", dir}, want: want{error: assert.Error}},
		{
			name: "missing e2e v0 dir",
			args: []string{"-v0", dir, "-v1", dir, "-e2e-v0", none, "-e2e-v1", dir},
			want: want{error: assert.Error},
		},
		{
			name: "missing e2e v1 dir",
			args: []string{"-v0", dir, "-v1", dir, "-e2e-v0", dir, "-e2e-v1", none},
			want: want{error: assert.Error},
		},
		{
			name: "invalid e2e YAML",
			args: []string{"-v0", dir, "-v1", dir, "-e2e-v0", e2eBad, "-e2e-v1", dir},
			want: want{error: assert.Error},
		},
		{
			name: "unwritable output",
			args: []string{"-v0", dir, "-v1", dir, "-e2e-v0", dir, "-e2e-v1", dir, "-o", filepath.Join(none, "x.md")},
			want: want{error: assert.Error},
		},
		{
			name: "unwritable e2e output",
			args: []string{"-v0", dir, "-v1", dir, "-e2e-v0", dir, "-e2e-v1", dir, "-e2e-o", filepath.Join(none, "x.md")},
			want: want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := t.TempDir()
			docs := []string{"golden-local-diff.md", "golden-e2e-diff.md"}
			args := slices.Concat(
				[]string{"-o", filepath.Join(out, docs[0]), "-e2e-o", filepath.Join(out, docs[1])},
				tt.args, // a flag given twice keeps its last value
			)
			if !tt.want.error(t, run(args)) || tt.want.docs == "" {
				return
			}
			for _, doc := range docs {
				got, err := os.ReadFile(filepath.Join(out, doc))
				require.NoError(t, err)
				want, err := os.ReadFile(filepath.Join(tt.want.docs, doc))
				require.NoError(t, err)
				assert.Equal(t, string(want), string(got), "docs/%s is out of date: run `make -C v1 golden-diff`", doc)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		goldens map[string]golden
	}
	tests := []struct {
		name  string
		files map[string]string // nil for a directory that doesn't exist
		want  want
	}{
		{
			name: "YAML files by test and row",
			files: map[string]string{
				"TestRoot/help.yaml":    "command: plumber help\nexit: 0\nstdout: |\n  help\nstderr: \"\"\n",
				"TestConfig/write.yaml": "command: plumber config\nexit: 2\nfiles:\n  a.json: \"1\"\n",
				"TestRoot/notes.txt":    "not a golden",
			},
			want: want{
				error: assert.NoError,
				goldens: map[string]golden{
					"TestRoot/help":    {Command: "plumber help", Stdout: "help\n"},
					"TestConfig/write": {Command: "plumber config", Exit: 2, Files: map[string]string{"a.json": "1"}},
				},
			},
		},
		{name: "empty directory", files: map[string]string{}, want: want{error: assert.NoError, goldens: map[string]golden{}}},
		{
			name:  "invalid YAML",
			files: map[string]string{"x.yaml": "exit: [\n"},
			want:  want{error: errorContains("read the golden files: ")},
		},
		{name: "missing directory", want: want{error: errorContains("read the golden files: ")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(t.TempDir(), "none")
			if tt.files != nil {
				root = writeFiles(t, tt.files)
			}
			got, err := load(root)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			assert.Equal(t, tt.want.goldens, got)
		})
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	v0, v1 := testGoldens()
	type want struct {
		error assert.ErrorAssertionFunc
		parts []string // parts of the document
		none  int      // count of "None." in the document
	}
	tests := []struct {
		name   string
		v0, v1 map[string]golden
		notes  map[string]string
		want   want
	}{
		{
			name:  "changed, new, identical and v0-only rows",
			v0:    v0,
			v1:    v1,
			notes: testNotes(),
			want: want{
				error: assert.NoError,
				parts: []string{
					"| 3 | 1 | 1 | 1 |",
					"### TestRoot/changed\n\n`$ plumber bogus`, exit 1 (v0: 2)\n\nExit 1.\n",
					"- Error: bogus\n+ ␛[31mERR␛[0m bogus\n",
					"`$ plumber version --nope` (v0: `$ plumber analyze --nope`)",
					"The file `a.json` differs.",
					"### TestRoot/new\n\n`$ plumber version --short`, exit 0\n\nNew row.\n\nstdout:\n\n```\ndev\n```\n",
					"## Identical\n\n- `TestRoot/same`\n",
					"- TestOld (1): `gone`\n",
				},
			},
		},
		{name: "no golden file", want: want{error: assert.NoError, parts: []string{"| 0 | 0 | 0 | 0 |"}, none: 3}},
		{
			name:  "missing note",
			v0:    v0,
			v1:    v1,
			notes: without(testNotes(), "TestRoot/new"),
			want:  want{error: errorContains("notes.go: add a note for [TestRoot/new]")},
		},
		{
			name:  "note for an identical row",
			v0:    v0,
			v1:    v1,
			notes: with(testNotes(), "TestRoot/same"),
			want:  want{error: errorContains("remove the note for [TestRoot/same]")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := render(tt.v0, tt.v1, tt.notes)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			for _, part := range tt.want.parts {
				assert.Contains(t, doc, part)
			}
			assert.Equal(t, tt.want.none, strings.Count(doc, "None."), "count of \"None.\" in:\n%s", doc)
		})
	}
}

func TestEqual(t *testing.T) {
	t.Parallel()
	base := golden{Command: "c", Exit: 1, Stdout: "o", Stderr: "e", Files: map[string]string{"f": "1"}}
	type want struct {
		equal bool
	}
	tests := []struct {
		name string
		b    golden
		want want
	}{
		{
			name: "same",
			b:    golden{Command: "c", Exit: 1, Stdout: "o", Stderr: "e", Files: map[string]string{"f": "1"}},
			want: want{equal: true},
		},
		{name: "command", b: golden{Command: "x", Exit: 1, Stdout: "o", Stderr: "e", Files: map[string]string{"f": "1"}}},
		{name: "exit", b: golden{Command: "c", Exit: 2, Stdout: "o", Stderr: "e", Files: map[string]string{"f": "1"}}},
		{name: "stdout", b: golden{Command: "c", Exit: 1, Stdout: "x", Stderr: "e", Files: map[string]string{"f": "1"}}},
		{name: "stderr", b: golden{Command: "c", Exit: 1, Stdout: "o", Stderr: "x", Files: map[string]string{"f": "1"}}},
		{name: "file content", b: golden{Command: "c", Exit: 1, Stdout: "o", Stderr: "e", Files: map[string]string{"f": "2"}}},
		{name: "no file", b: golden{Command: "c", Exit: 1, Stdout: "o", Stderr: "e"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.equal, equal(base, tt.b))
		})
	}
}

func TestWriteChanged(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name     string
		old, cur golden
		want     want
	}{
		{
			name: "only the exit code",
			old:  golden{Command: "c", Exit: 2, Stdout: "o\n"},
			cur:  golden{Command: "c", Exit: 1, Stdout: "o\n"},
			want: want{out: "\n### k\n\n`$ c`, exit 1 (v0: 2)\n\nNote.\n"},
		},
		{
			name: "stdout and stderr",
			old:  golden{Command: "c", Stdout: "a\n", Stderr: "x\n"},
			cur:  golden{Command: "c", Stdout: "b\n", Stderr: "y\n"},
			want: want{out: "\n### k\n\n`$ c`, exit 0\n\nNote.\n" +
				"\nstdout:\n\n```diff\n- a\n+ b\n```\n" +
				"\nstderr:\n\n```diff\n- x\n+ y\n```\n"},
		},
		{
			name: "files of the rewrite that differ, sorted",
			old:  golden{Command: "c", Files: map[string]string{"a.json": "1", "same.json": "1", "gone.json": "1"}},
			cur:  golden{Command: "c", Files: map[string]string{"b.json": "1", "a.json": "2", "same.json": "1"}},
			want: want{out: "\n### k\n\n`$ c`, exit 0\n\nNote.\n" +
				"\nThe file `a.json` differs.\n\nThe file `b.json` differs.\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeChanged(&b, "k", tt.old, tt.cur, "Note.")
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestWriteCall(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name       string
		oldCommand string
		command    string
		oldExit    int
		exit       int
		want       want
	}{
		{
			name:       "same command and exit",
			oldCommand: "c",
			command:    "c",
			want:       want{out: "\n### k\n\n`$ c`, exit 0\n\nNote.\n"},
		},
		{
			name:       "another command",
			oldCommand: "old",
			command:    "c",
			want:       want{out: "\n### k\n\n`$ c` (v0: `$ old`), exit 0\n\nNote.\n"},
		},
		{
			name:       "another exit",
			oldCommand: "c",
			command:    "c",
			oldExit:    2,
			exit:       1,
			want:       want{out: "\n### k\n\n`$ c`, exit 1 (v0: 2)\n\nNote.\n"},
		},
		{
			name:       "both",
			oldCommand: "old",
			command:    "c",
			oldExit:    2,
			exit:       1,
			want:       want{out: "\n### k\n\n`$ c` (v0: `$ old`), exit 1 (v0: 2)\n\nNote.\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeCall(&b, "k", tt.oldCommand, tt.command, tt.oldExit, tt.exit, "Note.")
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestWriteDiff(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name     string
		old, cur string
		want     want
	}{
		{name: "escape made visible", old: "", cur: "\x1b[31mERR\n", want: want{out: "```diff\n+ ␛[31mERR\n```\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeDiff(&b, tt.old, tt.cur)
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestWriteAdded(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name string
		cur  golden
		want want
	}{
		{name: "no output", cur: golden{Command: "c", Exit: 1}, want: want{out: "\n### k\n\n`$ c`, exit 1\n\nNote.\n"}},
		{
			name: "stdout and stderr",
			cur:  golden{Command: "c", Stdout: "out\n", Stderr: "\x1b[31mERR\x1b[0m\n"},
			want: want{out: "\n### k\n\n`$ c`, exit 0\n\nNote.\n" +
				"\nstdout:\n\n```\nout\n```\n" +
				"\nstderr:\n\n```\n␛[31mERR␛[0m\n```\n"},
		},
		{
			name: "output without a final newline",
			cur:  golden{Command: "c", Stdout: "dev"},
			want: want{out: "\n### k\n\n`$ c`, exit 0\n\nNote.\n\nstdout:\n\n```\ndev\n```\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeAdded(&b, "k", tt.cur, "Note.")
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestWriteGrouped(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name string
		keys []string
		want want
	}{
		{name: "no key", want: want{out: "None.\n"}},
		{
			name: "rows by test, tests sorted",
			keys: []string{"TestB/z", "TestA/x", "TestA/y"},
			want: want{out: "- TestA (2): `x`, `y`\n- TestB (1): `z`\n"},
		},
		{
			name: "e2e keys group by provider and test",
			keys: []string{"github/TestA/x"},
			want: want{out: "- github/TestA (1): `x`\n"},
		},
		{name: "key without a test", keys: []string{"solo"}, want: want{out: "-  (1): `solo`\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeGrouped(&b, tt.keys)
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestVisible(t *testing.T) {
	t.Parallel()
	type want struct {
		s string
	}
	tests := []struct {
		name string
		s    string
		want want
	}{
		{name: "no escape", s: "ERR bogus", want: want{s: "ERR bogus"}},
		{name: "color codes", s: "\x1b[31mERR\x1b[0m bogus", want: want{s: "␛[31mERR␛[0m bogus"}},
		{name: "empty", s: "", want: want{s: ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.s, visible(tt.s))
		})
	}
}
