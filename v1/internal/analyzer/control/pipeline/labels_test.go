package pipeline

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

var dollars = LabelSyntax{
	Variable: regexp.MustCompile(`\$(\w+)`), MatrixVariable: regexp.MustCompile(`\$(\w+)`),
	Split: func(text string) []string { return strings.Split(text, "/") },
}

var folded = LabelSyntax{
	Variable: regexp.MustCompile(`\$\w+`), MatrixVariable: regexp.MustCompile(`\$(?:m_(\w+))`), IgnoreCase: true,
	Normalize: func(text string) string { return strings.ReplaceAll(text, " ", "") }, Counters: []string{"$run"},
}

func unlimited(...string) bool { return true }

func within(limit int) func(texts ...string) bool {
	return func(texts ...string) bool {
		limit -= len(strings.Join(texts, ""))
		return limit >= 0
	}
}

func texts(labels []RunnerLabel) []string {
	var out []string
	for _, l := range labels {
		out = append(out, l.Text)
	}
	return out
}

func numbered(n int) []map[string]string {
	var out []map[string]string
	for i := range n {
		out = append(out, map[string]string{"N": strconv.Itoa(i)})
	}
	return out
}

func TestLabelSyntaxRequests(t *testing.T) {
	t.Parallel()
	type request struct {
		labels, written []string
		group           string
		matrix          map[string]string
	}
	type want struct {
		requests []request
	}
	unset := map[string]string{}
	tests := []struct {
		name   string
		ask    RunnerAsk
		matrix []map[string]string
		want   want
	}{
		{name: "nothing", want: want{[]request{{matrix: unset}}}},
		{
			name: "labels in one text, and a group", ask: RunnerAsk{Labels: []string{"a/b"}, OneText: true, Group: "g"},
			want: want{[]request{{labels: []string{"a", "b"}, written: []string{"a/b"}, group: "g", matrix: unset}}},
		},
		{
			name: "a combination each, once", ask: RunnerAsk{Labels: []string{"$A-$B", "x"}},
			matrix: []map[string]string{{"A": "1", "B": "2"}, {"A": "2"}, {"A": "1", "B": "2", "C": "3"}},
			want: want{[]request{
				{labels: []string{"1-2", "x"}, matrix: map[string]string{"A": "1", "B": "2"}}, {labels: []string{"2-$B", "x"}, matrix: map[string]string{"A": "2"}},
			}},
		},
		{
			name: "a matrix the runner doesn't read", ask: RunnerAsk{Labels: []string{"x"}}, matrix: []map[string]string{{"A": "1"}, {"A": "2"}},
			want: want{[]request{{labels: []string{"x"}, matrix: unset}}},
		},
		{
			name: "a text of the matrix that holds several labels", ask: RunnerAsk{Labels: []string{"$A"}, OneText: true}, matrix: []map[string]string{{"A": "a/b"}},
			want: want{[]request{{labels: []string{"a", "b"}, written: []string{"a/b"}, matrix: map[string]string{"A": "a/b"}}}},
		},
		{name: "a list keeps its labels whole", ask: RunnerAsk{Labels: []string{"a/b"}}, want: want{[]request{{labels: []string{"a/b"}, matrix: unset}}}},
		{name: "over the budget", ask: RunnerAsk{Labels: []string{strings.Repeat("a", 201)}}},
		{name: "over the budget once expanded", ask: RunnerAsk{Labels: []string{"$A"}}, matrix: []map[string]string{{"A": strings.Repeat("a", 201)}}},
		{name: "too many combinations", ask: RunnerAsk{Group: "$N"}, matrix: numbered(maxCombinations + 1), want: want{[]request{{group: "$N", matrix: unset}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			requests, ok := dollars.Requests(tt.ask, tt.matrix, within(200))
			assert.Equal(t, tt.want.requests != nil, ok)
			for _, r := range requests {
				one := request{labels: texts(r.Labels), written: texts(r.Written), matrix: r.Matrix}
				if r.Group != nil {
					one.group = r.Group.Text
				}
				got.requests = append(got.requests, one)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLabelSyntaxCombinations(t *testing.T) {
	t.Parallel()
	type want struct {
		requests int
	}
	tests := []struct {
		name   string
		labels []string
		matrix []map[string]string
		want   want
	}{
		{name: "at the limit", labels: []string{"$N"}, matrix: numbered(maxCombinations), want: want{maxCombinations}},
		{name: "over the limit", labels: []string{"$N"}, matrix: numbered(maxCombinations + 1)},
		{name: "over the limit, on the same labels", labels: []string{"$N"}, matrix: append(numbered(maxCombinations), numbered(3)...), want: want{maxCombinations}},
		{name: "no label", matrix: numbered(2)},
		{name: "no matrix", labels: []string{"$N"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := dollars.combinations(RunnerAsk{Labels: tt.labels}, tt.matrix, unlimited)
			assert.True(t, ok)
			assert.Equal(t, tt.want, want{requests: len(got)})
		})
	}
}

func TestLabelSyntaxMatrixNames(t *testing.T) {
	t.Parallel()
	type want struct {
		names map[string]bool
	}
	tests := []struct {
		name string
		ask  RunnerAsk
		want want
	}{
		{name: "none", ask: RunnerAsk{Labels: []string{"corp"}}, want: want{map[string]bool{}}},
		{name: "the labels and the group, in lower case", ask: RunnerAsk{Labels: []string{"a-$m_OS"}, Group: "$m_pool"}, want: want{map[string]bool{"os": true, "pool": true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{names: folded.matrixNames(tt.ask)})
		})
	}
}

func TestLabelSyntaxExpand(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxLabelLen)
	type want struct {
		values RunnerAsk
		used   map[string]string
	}
	tests := []struct {
		name   string
		syntax LabelSyntax
		ask    RunnerAsk
		want   want
	}{
		{
			name: "labels and the group", syntax: dollars, ask: RunnerAsk{Labels: []string{"$A", "x-$A"}, OneText: true, Group: "$B"},
			want: want{RunnerAsk{Labels: []string{"1", "x-1"}, OneText: true, Group: "2"}, map[string]string{"A": "1", "B": "2"}},
		},
		{name: "a variable the combination doesn't set", syntax: dollars, ask: RunnerAsk{Labels: []string{"$C-$B"}}, want: want{RunnerAsk{Labels: []string{"$C-2"}}, map[string]string{"B": "2"}}},
		{name: "no variable", syntax: dollars, ask: RunnerAsk{Labels: []string{"corp"}}, want: want{RunnerAsk{Labels: []string{"corp"}}, map[string]string{}}},
		{name: "a name in another case", syntax: folded, ask: RunnerAsk{Group: "$m_LOW"}, want: want{RunnerAsk{Group: "3"}, map[string]string{"LOW": "3"}}},
		{name: "a value too long for a label", syntax: dollars, ask: RunnerAsk{Labels: []string{"$LONG", "$MAX", "x$MAX"}}, want: want{RunnerAsk{Labels: []string{"$LONG", long, "x$MAX"}}, map[string]string{"MAX": long}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			values, used := tt.syntax.expand(tt.ask, map[string]string{"A": "1", "B": "2", "low": "3", "MAX": long, "LONG": long + "a"})
			assert.Equal(t, tt.want, want{values, used})
		})
	}
}

func TestLabelSyntaxLabel(t *testing.T) {
	t.Parallel()
	type want struct {
		label RunnerLabel
	}
	tests := []struct {
		name   string
		syntax LabelSyntax
		text   string
		want   want
	}{
		{name: "fixed", syntax: dollars, text: "Corp", want: want{RunnerLabel{Text: "Corp", Match: "Corp", Prefix: "Corp", Suffix: "Corp"}}},
		{name: "a variable", syntax: dollars, text: "$P", want: want{RunnerLabel{Text: "$P", Match: "$P", Variable: true, Values: []string{"", "\x00\x00"}}}},
		{
			name: "text around two variables", syntax: dollars, text: "a-$P.b-$Q.c",
			want: want{RunnerLabel{Text: "a-$P.b-$Q.c", Match: "a-$P.b-$Q.c", Variable: true, Values: []string{"a-.b-.c", "a-\x00\x00.b-\x00\x00.c"}, Prefix: "a-", Suffix: ".c"}},
		},
		{name: "a case and spaces that don't count", syntax: folded, text: "Big GPU", want: want{RunnerLabel{Text: "BigGPU", Match: "biggpu", Prefix: "biggpu", Suffix: "biggpu"}}},
		{
			name: "a counter", syntax: folded, text: "A.$RUN-b",
			want: want{RunnerLabel{Text: "A.$RUN-b", Match: "a.$run-b", Variable: true, Values: []string{"a.-b", "a.\x00\x00-b"}, Prefix: "a.", Suffix: "-b", Digits: `(?s)^a\.[0-9]+-b$`}},
		},
		{name: "a counter next to a variable", syntax: folded, text: "$run-$x", want: want{RunnerLabel{Text: "$run-$x", Match: "$run-$x", Variable: true, Values: []string{"-", "\x00\x00-\x00\x00"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{label: tt.syntax.label(tt.text)})
		})
	}
}

func TestLabelSyntaxPattern(t *testing.T) {
	t.Parallel()
	type want struct {
		pattern LabelPattern
	}
	tests := []struct {
		name   string
		syntax LabelSyntax
		glob   string
		want   want
	}{
		{name: "literal", syntax: dollars, glob: "corp", want: want{LabelPattern{Regex: "(?s)^corp$", Prefix: "corp", Suffix: "corp", Literal: true}}},
		{name: "wildcards", syntax: dollars, glob: "runner-*-?-prod", want: want{LabelPattern{Regex: "(?s)^runner-.*-.-prod$", Prefix: "runner-", Suffix: "-prod"}}},
		{name: "a variable", syntax: dollars, glob: "$Q*", want: want{LabelPattern{Regex: `(?s)^\$Q.*$`, Prefix: "$Q", Variable: true}}},
		{
			name: "a GitHub expression", syntax: dollars, glob: "${{ matrix.os }}",
			want: want{LabelPattern{Regex: `(?s)^\$\{\{ matrix\.os \}\}$`, Prefix: "${{ matrix.os }}", Suffix: "${{ matrix.os }}", Literal: true, Github: true}},
		},
		{name: "a case and spaces that don't count", syntax: folded, glob: "Big *", want: want{LabelPattern{Regex: "(?s)^big.*$", Prefix: "big"}}},
		{name: "not a glob", syntax: dollars, glob: "[z-a]", want: want{LabelPattern{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{pattern: tt.syntax.pattern(tt.glob)})
		})
	}
}

func TestLiteralEnds(t *testing.T) {
	t.Parallel()
	type want struct {
		prefix, suffix string
		literal        bool
	}
	tests := []struct {
		glob string
		want want
	}{
		{"corp", want{"corp", "corp", true}},
		{"", want{"", "", true}},
		{"*-gpu", want{"", "-gpu", false}},
		{`corp\*`, want{"corp", "", false}},
		{`a\bc`, want{"a", "c", false}},
		{`a\éc`, want{"a", "c", false}},
		{`a\`, want{"a", "", false}},
		{"a[b", want{"a[b", "a[b", true}},
		{"a]b[c", want{"a]b[c", "a]b[c", true}},
		{"*a[b", want{"", "a[b", false}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			prefix, suffix, literal := literalEnds(tt.glob)
			assert.Equal(t, tt.want, want{prefix, suffix, literal})
		})
	}
}
