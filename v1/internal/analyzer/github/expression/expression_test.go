package expression

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReplaceAll(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "each expression", text: "a ${{ x }} b ${{ y }}", want: want{text: "a <${{ x }}> b <${{ y }}>"}},
		{name: "none", text: "a", want: want{text: "a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, ReplaceAll(tt.text, func(e string) string { return "<" + e + ">" }))
		})
	}
}

func TestAll(t *testing.T) {
	t.Parallel()
	type want struct {
		expressions []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "two, one on two lines", text: "a-${{ x }}-${{\n y }}", want: want{expressions: []string{"${{ x }}", "${{\n y }}"}}},
		{name: "none", text: "$x {{ y }}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.expressions, All(tt.text))
		})
	}
}

func TestUnwrap(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "one expression", text: " ${{ github.sha }} ", want: want{text: "github.sha"}},
		{name: "text around it", text: "refs/${{ github.sha }}", want: want{text: "refs/${{ github.sha }}"}},
		{name: "text after it", text: "${{ github.sha }}/x", want: want{text: "${{ github.sha }}/x"}},
		{name: "two expressions", text: "${{ a }}${{ b }}", want: want{text: "${{ a }}${{ b }}"}},
		{name: "no expression", text: "main", want: want{text: "main"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, Unwrap(tt.text))
		})
	}
}

func TestValues(t *testing.T) {
	t.Parallel()
	type want struct {
		refs    []string
		inJSON  []string
		decoded []string
		member  string
		tooDeep bool
	}
	tests := []struct {
		expression string
		want       want
	}{
		{expression: "${{ github.sha }}", want: want{refs: []string{"github.sha"}}},
		{expression: "needs.a-b.outputs.sha || github.sha", want: want{refs: []string{"github.sha", "needs.a-b.outputs.sha"}}},
		{expression: "github.event_name == 'push' && github.sha || github.head_ref", want: want{refs: []string{"github.head_ref", "github.sha"}}},
		{expression: "github.head_ref && github.sha", want: want{refs: []string{"github.sha"}}},
		{expression: "github.head_ref == github.sha"},
		{expression: "(github.head_ref) != 'x'"},
		{expression: "github.run_number > 3"},
		{expression: "!github.head_ref"},
		{expression: "contains(github.head_ref, 'x')"},
		{expression: "startsWith(github.ref, 'refs/tags/') && github.ref || 'main'", want: want{refs: []string{"github.ref"}}},
		{expression: "format('refs/pull/{0}/merge', github.event.number)", want: want{refs: []string{"github.event.number"}}},
		{expression: "format('it''s {0}', (a.b || c.d))", want: want{refs: []string{"a.b", "c.d"}}},
		{expression: "fromJSON(needs.a.outputs.json).sha", want: want{decoded: []string{"needs.a.outputs.json"}, member: "sha"}},
		{expression: "fromJSON(a.b)['c'].d", want: want{decoded: []string{"a.b"}, member: "c"}},
		{expression: "fromJSON(a.b).*.d", want: want{decoded: []string{"a.b"}}},
		{expression: "fromJSON(format('{0}', a.b)).c", want: want{decoded: []string{"a.b"}}},
		{expression: "fromJSON(fromJSON(a.b)[x]).d", want: want{decoded: []string{"a.b"}}},
		{expression: "fromJSON(a.b)['c.d']", want: want{decoded: []string{"a.b"}}},
		{expression: "fromJSON(a.b)['c d']", want: want{decoded: []string{"a.b"}}},
		{expression: "fromJSON(fromJSON(a.b).c).d", want: want{decoded: []string{"a.b"}, member: "c"}},
		{expression: "toJSON(github.head_ref) || github.sha", want: want{refs: []string{"github.sha"}, inJSON: []string{"github.head_ref"}}},
		{expression: "a.b || toJSON(a.b) || a.b", want: want{refs: []string{"a.b"}, inJSON: []string{"a.b"}}},
		{expression: "toJSON(a.b) || a.b", want: want{refs: []string{"a.b"}, inJSON: []string{"a.b"}}},
		{expression: "fromJSON(toJSON(a.b)) || toJSON(a.b) || a.b", want: want{refs: []string{"a.b"}, inJSON: []string{"a.b"}, decoded: []string{"a.b"}}},
		{expression: "fromJSON(toJSON(a.b)).c.d", want: want{decoded: []string{"a.b.c.d"}}},
		{expression: "github['head_ref']", want: want{refs: []string{"github.head_ref"}}},
		{expression: "needs['a'].outputs.sha", want: want{refs: []string{"needs.a.outputs.sha"}}},
		{expression: "github.event.commits[0].id", want: want{refs: []string{"github.event.commits.*.id"}}},
		{expression: "github.event[format('{0}', inputs.x)].id", want: want{refs: []string{"github.event.*.id"}}},
		{expression: "github.event.commits[contains(a[0], 'a') && 0 == 1].message", want: want{refs: []string{"github.event.commits.*.message"}}},
		{expression: "github.event[0", want: want{refs: []string{"github.event.*"}}},
		{expression: "github.sha github.ref || github.head_ref", want: want{refs: []string{"github.head_ref", "github.sha"}}},
		{expression: "github.sha 'x' (a && b) || github.head_ref", want: want{refs: []string{"github.head_ref", "github.sha"}}},
		{expression: "github.sha || github.sha", want: want{refs: []string{"github.sha"}}},
		{expression: "github.sha ) || x", want: want{refs: []string{"github.sha"}}},
		{expression: "true || 'main' || 42 || null"},
		{expression: "&& ||"},
		{expression: ""},
		{expression: strings.Repeat("(", 100000) + "github.sha", want: want{tooDeep: true}},
	}
	for _, tt := range tests {
		t.Run(tt.expression[:min(len(tt.expression), 60)], func(t *testing.T) {
			t.Parallel()
			values, complete := Values(tt.expression)
			got := want{tooDeep: !complete}
			for _, v := range values {
				got.member = v.Member
				switch {
				case v.InJSON:
					got.inJSON = append(got.inJSON, v.Ref)
				case v.Decoded:
					got.decoded = append(got.decoded, v.Ref)
				default:
					got.refs = append(got.refs, v.Ref)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLocate(t *testing.T) {
	t.Parallel()
	type want struct {
		located []Located
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "none", text: "a\nb"},
		{name: "braces in a text", text: "a ${{ f('}}', 'it''s}}') }} ${{ b }}", want: want{located: []Located{{Text: "${{ f('}}', 'it''s}}') }}", Line: 1}, {Text: "${{ b }}", Line: 1}}}},
		{name: "on their lines", text: "a ${{ b }}\n\n${{ c }} ${{\n d }}\n${{ e }}", want: want{located: []Located{
			{Text: "${{ b }}", Line: 1}, {Text: "${{ c }}", Line: 3}, {Text: "${{\n d }}", Line: 3}, {Text: "${{ e }}", Line: 5},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.located, Locate(tt.text))
		})
	}
}

func TestOneLine(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "spaces and line breaks", text: "${{  a\n\t||  b }}", want: want{text: "${{ a || b }}"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, OneLine(tt.text))
		})
	}
}

func TestReferences(t *testing.T) {
	t.Parallel()
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "no expression", text: "secrets.A"},
		{name: "each one, in order", text: "a ${{ secrets.A || github.ref }} b ${{ env.B }}", want: want{[]string{"secrets.A", "github.ref", "env.B"}}},
		{name: "a member in brackets, and spaces", text: "${{ secrets[ 'A' ].x || secrets . B }}", want: want{[]string{"secrets.A.x", "secrets.B"}}},
		{name: "a member only the run knows", text: "${{ secrets[matrix.name] }}", want: want{[]string{"secrets", "matrix.name"}}},
		{name: "a whole context", text: "${{ toJSON(Secrets) }}", want: want{[]string{"Secrets"}}},
		{name: "a function, a text and a name that isn't a context", text: "${{ env(x) || format('{{0}} secrets.A', true) }}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{refs: References(tt.text)})
		})
	}
}

func TestPattern(t *testing.T) {
	t.Parallel()
	type want struct {
		expression string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "braces in a string", text: "a-${{ format('{0}}}', x) }}-b", want: want{"${{ format('{0}}}', x) }}"}},
		{name: "none", text: "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{expression: Pattern().FindString(tt.text)})
		})
	}
}
