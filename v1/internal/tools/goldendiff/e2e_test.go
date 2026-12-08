package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func testE2EGoldens() (v0, v1 map[string]e2eGolden) {
	v0 = map[string]e2eGolden{
		"github/TestA/changed": {Command: "plumber analyze x --config c.yaml", Exit: 1, Report: `{"findings": [1], "old": {"a": 1}, "shared": "v0"}`},
		"github/TestA/same":    {Command: "plumber analyze x", Exit: 1, Report: `{"a": 1}`},
		"gitlab/TestB/gone":    {Command: "plumber analyze y", Exit: 0, Report: `{}`},
	}
	v1 = map[string]e2eGolden{
		"github/TestA/changed": {Command: "plumber analyze x", Exit: 1, Report: `{"findings": [1], "new": [2], "shared": "v1"}`},
		"github/TestA/same":    {Command: "plumber analyze x", Exit: 1, Report: `{"a": 1}`},
		"github/TestA/new":     {Command: "plumber analyze z", Exit: 0, Report: "{\n  \"findings\": []\n}\n"},
	}
	return v0, v1
}

func testE2ENotes() map[string]string {
	return map[string]string{"github/TestA/changed": "Changed.", "github/TestA/new": "New."}
}

// reports returns the goldens of one changed row, github/T/r, from its two
// reports.
func reports(v0Report, v1Report string) (v0, v1 map[string]e2eGolden) {
	return map[string]e2eGolden{"github/T/r": {Report: v0Report}}, map[string]e2eGolden{"github/T/r": {Report: v1Report}}
}

func TestLoadE2E(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		goldens map[string]e2eGolden
	}
	tests := []struct {
		name  string
		files map[string]string // nil for a directory that doesn't exist
		want  want
	}{
		{
			name: "goldens by provider, test and row; inputs left out",
			files: map[string]string{
				"github/golden/TestA/row.yaml": "command: plumber analyze x\nexit: 1\nreport: |\n  {}\n",
				"gitlab/golden/TestB/row.yaml": "command: plumber analyze y\nexit: 0\nreport: \"\"\n",
				"github/inputs/c.plumber.yaml": "version: \"2.0\"\n",
				"github/golden/TestA/note.txt": "not a golden",
			},
			want: want{
				error: assert.NoError,
				goldens: map[string]e2eGolden{
					"github/TestA/row": {Command: "plumber analyze x", Exit: 1, Report: "{}\n"},
					"gitlab/TestB/row": {Command: "plumber analyze y"},
				},
			},
		},
		{name: "empty directory", files: map[string]string{}, want: want{error: assert.NoError, goldens: map[string]e2eGolden{}}},
		{
			name:  "invalid YAML",
			files: map[string]string{"github/golden/TestX/row.yaml": "exit: [\n"},
			want:  want{error: errorContains("read the e2e golden files: ")},
		},
		{name: "missing directory", want: want{error: errorContains("read the e2e golden files: ")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(t.TempDir(), "none")
			if tt.files != nil {
				root = writeFiles(t, tt.files)
			}
			got, err := loadE2E(root)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			assert.Equal(t, tt.want.goldens, got)
		})
	}
}

func TestRenderE2E(t *testing.T) {
	t.Parallel()
	v0, v1 := testE2EGoldens()
	notJSONv0, notJSONv1 := reports("nope", "{}")
	okV0, notObjectV1 := reports("{}", "[1]")
	type want struct {
		error  assert.ErrorAssertionFunc
		parts  []string // parts of the document
		absent string   // a part the document must not have
		none   int      // count of "None." in the document
	}
	tests := []struct {
		name   string
		v0, v1 map[string]e2eGolden
		notes  map[string]string
		want   want
	}{
		{
			name:  "changed, new, identical and v0-only rows",
			v0:    v0,
			v1:    v1,
			notes: testE2ENotes(),
			want: want{
				error: assert.NoError,
				parts: []string{
					"| 1 | 1 | 1 | 1 |",
					"`$ plumber analyze x` (v0: `$ plumber analyze x --config c.yaml`), exit 1\n\nChanged.\n",
					"Only in the v0 report (1): `old`.\n",
					"New in the v1 report, `new`:\n\n```json\n[\n  2\n]\n```\n",
					"`shared` differs:\n\n```diff\n- \"v0\"\n+ \"v1\"\n```\n",
					"### github/TestA/new\n\n`$ plumber analyze z`, exit 0\n\nNew.\n\nreport:\n\n```json\n{\n  \"findings\": []\n}\n```\n",
					"## Identical\n\n- `github/TestA/same`\n",
					"- gitlab/TestB (1): `gone`\n",
				},
				absent: "`findings` differs", // an equal key is no difference
			},
		},
		{name: "no golden file", want: want{error: assert.NoError, parts: []string{"| 0 | 0 | 0 | 0 |"}, none: 3}},
		{
			name:  "missing note",
			v0:    v0,
			v1:    v1,
			notes: without(testE2ENotes(), "github/TestA/new"),
			want:  want{error: errorContains("notes.go: add a note for [github/TestA/new]")},
		},
		{
			name:  "note for an identical row",
			v0:    v0,
			v1:    v1,
			notes: with(testE2ENotes(), "github/TestA/same"),
			want:  want{error: errorContains("remove the note for [github/TestA/same]")},
		},
		{
			name:  "v0 report that is not JSON",
			v0:    notJSONv0,
			v1:    notJSONv1,
			notes: map[string]string{"github/T/r": "x"},
			want:  want{error: errorContains("github/T/r (v0): parse the report")},
		},
		{
			name:  "v1 report that is no object",
			v0:    okV0,
			v1:    notObjectV1,
			notes: map[string]string{"github/T/r": "x"},
			want:  want{error: errorContains("github/T/r (v1): parse the report")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := renderE2E(tt.v0, tt.v1, tt.notes)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			for _, part := range tt.want.parts {
				assert.Contains(t, doc, part)
			}
			if tt.want.absent != "" {
				assert.NotContains(t, doc, tt.want.absent)
			}
			assert.Equal(t, tt.want.none, strings.Count(doc, "None."), "count of \"None.\" in:\n%s", doc)
		})
	}
}

func TestWriteE2EChanged(t *testing.T) {
	t.Parallel()
	const call = "\n### k\n\n`$ c`, exit 1\n\nNote.\n"
	type want struct {
		error assert.ErrorAssertionFunc
		out   string
	}
	tests := []struct {
		name     string
		old, cur string // reports
		want     want
	}{
		{name: "same keys and values", old: `{"a": 1}`, cur: `{"a":1}`, want: want{error: assert.NoError, out: call}},
		{
			name: "keys only v0 has, sorted",
			old:  `{"z": 1, "b": 2, "a": 3}`,
			cur:  `{"a": 3}`,
			want: want{error: assert.NoError, out: call + "\nOnly in the v0 report (2): `b`, `z`.\n"},
		},
		{
			name: "key only v1 has",
			old:  `{}`,
			cur:  `{"new": [2]}`,
			want: want{error: assert.NoError, out: call + "\nNew in the v1 report, `new`:\n\n```json\n[\n  2\n]\n```\n"},
		},
		{
			name: "key whose value differs",
			old:  `{"shared": "v0"}`,
			cur:  `{"shared": "v1"}`,
			want: want{error: assert.NoError, out: call + "\n`shared` differs:\n\n```diff\n- \"v0\"\n+ \"v1\"\n```\n"},
		},
		{
			name: "v0-only keys first, then the keys of v1 in order",
			old:  `{"findings": [1], "old": {"a": 1}, "shared": "v0"}`,
			cur:  `{"findings": [1], "new": [2], "shared": "v1"}`,
			want: want{error: assert.NoError, out: call + "\nOnly in the v0 report (1): `old`.\n" +
				"\nNew in the v1 report, `new`:\n\n```json\n[\n  2\n]\n```\n" +
				"\n`shared` differs:\n\n```diff\n- \"v0\"\n+ \"v1\"\n```\n"},
		},
		{name: "v0 report that is not JSON", old: "nope", cur: "{}", want: want{error: errorContains("k (v0): parse the report")}},
		{name: "v1 report that is not JSON", old: "{}", cur: "nope", want: want{error: errorContains("k (v1): parse the report")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			old, cur := e2eGolden{Command: "c", Exit: 1, Report: tt.old}, e2eGolden{Command: "c", Exit: 1, Report: tt.cur}
			err := writeE2EChanged(&b, "k", old, cur, "Note.")
			if !tt.want.error(t, err) || err != nil {
				return
			}
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestTopLevel(t *testing.T) {
	t.Parallel()
	type want struct {
		error  assert.ErrorAssertionFunc
		values map[string]string
	}
	tests := []struct {
		name   string
		report string
		want   want
	}{
		{name: "empty object", report: `{}`, want: want{error: assert.NoError, values: map[string]string{}}},
		{
			name:   "each value indented by two spaces",
			report: `{"a": 1, "b": {"c": [1]}, "d":   "s"}`,
			want: want{
				error:  assert.NoError,
				values: map[string]string{"a": "1", "b": "{\n  \"c\": [\n    1\n  ]\n}", "d": `"s"`},
			},
		},
		{name: "not JSON", report: "nope", want: want{error: assert.Error}},
		{name: "not an object", report: "[1]", want: want{error: assert.Error}},
		{name: "empty", report: "", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := topLevel(tt.report)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.values, got)
		})
	}
}
