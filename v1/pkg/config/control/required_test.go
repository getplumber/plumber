package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRequiredGroups(t *testing.T) {
	t.Parallel()
	type want struct {
		groups [][]string
		error  string
	}
	tests := []struct {
		name     string
		required string
		groups   [][]string
		want     want
	}{
		{name: "groups as written", groups: [][]string{{"a", "b"}, {"c"}}, want: want{groups: [][]string{{"a", "b"}, {"c"}}}},
		{name: "neither", want: want{}},
		{name: "one path", required: "a", want: want{groups: [][]string{{"a"}}}},
		{name: "AND binds tighter than OR", required: "a AND b or c", want: want{groups: [][]string{{"a", "b"}, {"c"}}}},
		{
			name:     "parentheses distribute",
			required: "(a OR b) AND (c OR d)",
			want:     want{groups: [][]string{{"a", "c"}, {"a", "d"}, {"b", "c"}, {"b", "d"}}},
		},
		{name: "nested parentheses", required: "((a))and(b)", want: want{groups: [][]string{{"a", "b"}}}},
		{name: "both set", required: "a", groups: [][]string{{"b"}}, want: want{error: "required and required_groups are both set: keep one"}},
		{name: "operator first", required: "AND a", want: want{error: `required "AND a": unexpected "AND"`}},
		{name: "operator last", required: "a OR", want: want{error: `required "a OR": unexpected end`}},
		{name: "two paths with no operator", required: "a b", want: want{error: `required "a b": unexpected "b"`}},
		{name: "unclosed parenthesis", required: "(a OR b", want: want{error: `required "(a OR b": missing )`}},
		{name: "error inside parentheses", required: "(a OR)", want: want{error: `required "(a OR)": unexpected ")"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			groups, err := RequiredGroups(tt.required, tt.groups)
			got := want{groups: groups}
			if err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRequiredResolved(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		required Required
		want     [][]string
	}{
		{name: "the groups as written", required: Required{RequiredGroups: [][]string{{"a"}, {"b", "c"}}}, want: [][]string{{"a"}, {"b", "c"}}},
		{name: "an expression", required: Required{Required: "a OR (b AND c)"}, want: [][]string{{"a"}, {"b", "c"}}},
		{name: "nothing required", want: [][]string{}},
		{name: "an expression that doesn't parse fails closed", required: Required{Required: "a AND"}, want: [][]string{{"a AND"}}},
		{
			name:     "both set fails closed",
			required: Required{Required: "a", RequiredGroups: [][]string{{"b"}}},
			want:     [][]string{{"a"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.required.Resolved())
		})
	}
}
