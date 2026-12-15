package config

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveDepthMarshalJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name  string
		depth ResolveDepth
		want  want
	}{
		{name: "zero", want: want{json: `0`}},
		{name: "levels", depth: ResolveDepth{Levels: 2}, want: want{json: `2`}},
		{name: "max", depth: ResolveDepth{Max: true}, want: want{json: `"max"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.depth)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

func TestResolveDepthUnmarshalJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		depth ResolveDepth
		error string
	}
	tests := []struct {
		name string
		json string
		want want
	}{
		{name: "levels", json: `3`, want: want{depth: ResolveDepth{Levels: 3}}},
		{name: "max", json: `"max"`, want: want{depth: ResolveDepth{Max: true}}},
		{name: "null", json: `null`},
		{name: "string", json: `"2"`, want: want{depth: ResolveDepth{Levels: 2}}},
		{name: "other string", json: `"all"`, want: want{error: `resolve_depth: "all" is neither a number nor "max"`}},
		{name: "negative", json: `-1`, want: want{error: "resolve_depth: -1 is negative"}},
		{name: "not a number", json: `true`, want: want{error: "resolve_depth: json: cannot unmarshal bool into Go value of type int"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got ResolveDepth
			err := json.Unmarshal([]byte(tt.json), &got)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.depth, got)
		})
	}
}

func TestMinScoreMarshalJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name  string
		score MinScore
		want  want
	}{
		{name: "one letter", score: MinScore{Overall: "B"}, want: want{json: `"B"`}},
		{name: "stages", score: MinScore{Static: "A", Settings: "C"}, want: want{json: `{"static": "A", "settings": "C"}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.score)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

func TestMinScoreUnmarshalJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		score MinScore
		error string
	}
	tests := []struct {
		name string
		json string
		want want
	}{
		{name: "one letter", json: `"B"`, want: want{score: MinScore{Overall: "B"}}},
		{name: "stages", json: `{"static": "A", "depth": "C", "settings": "B"}`, want: want{score: MinScore{Static: "A", Depth: "C", Settings: "B"}}},
		{name: "string with stages", json: `"static=A"`, want: want{score: MinScore{Static: "A"}}},
		{name: "null", json: `null`},
		{name: "neither", json: `3`, want: want{error: "min_score: neither a letter nor an object of stage letters: json: cannot unmarshal number into Go value of type map[string]string"}},
		{name: "letter past E", json: `"F"`, want: want{error: `min_score: "F" is not a letter from A to E`}},
		{name: "lowercase letter with spaces", json: `" b "`, want: want{score: MinScore{Overall: "B"}}},
		{name: "lowercase stage letter", json: `{"depth": "c"}`, want: want{score: MinScore{Depth: "C"}}},
		{name: "empty letter", json: `""`, want: want{error: `min_score: "" is not a letter from A to E`}},
		{name: "unknown stage", json: `{"statc": "A"}`, want: want{error: `min_score: unknown stage "statc" (want static, depth or settings)`}},
		{name: "stage with an unknown letter", json: `{"depth": "A", "static": "Z"}`, want: want{error: `min_score: static: "Z" is not a letter from A to E`}},
		{name: "no stage", json: `{}`, want: want{error: "min_score: no stage given (want static, depth or settings)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got MinScore
			err := json.Unmarshal([]byte(tt.json), &got)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.score, got)
		})
	}
}

func TestResolveDepthUnmarshalMapstructure(t *testing.T) {
	t.Parallel()
	var got ResolveDepth
	require.NoError(t, got.UnmarshalMapstructure(2))
	assert.Equal(t, ResolveDepth{Levels: 2}, got)
}

func TestMinScoreUnmarshalMapstructure(t *testing.T) {
	t.Parallel()
	var got MinScore
	require.NoError(t, got.UnmarshalMapstructure(map[string]any{"static": "a"}))
	assert.Equal(t, MinScore{Static: "A"}, got)
}

func TestParseMinScore(t *testing.T) {
	t.Parallel()
	type want struct {
		score MinScore
		error string
	}
	tests := []struct {
		name string
		in   string
		want want
	}{
		{name: "one letter", in: "B", want: want{score: MinScore{Overall: "B"}}},
		{name: "lowercase with spaces", in: " b ", want: want{score: MinScore{Overall: "B"}}},
		{name: "stages", in: "static=A,depth=C,settings=B", want: want{score: MinScore{Static: "A", Depth: "C", Settings: "B"}}},
		{name: "stages with spaces", in: " static = a , depth=c ", want: want{score: MinScore{Static: "A", Depth: "C"}}},
		{name: "letter past E", in: "Z", want: want{error: `min_score: "Z" is not a letter from A to E`}},
		{name: "old stage name", in: "sanity=A", want: want{error: `min_score: unknown stage "sanity" (want static, depth or settings)`}},
		{name: "stage without a letter", in: "static", want: want{error: "min_score"}},
		{name: "pair without equal sign", in: "static=A,depth", want: want{error: `min_score: "depth" is not a stage=letter pair`}},
		{name: "stage twice", in: "static=A,static=B", want: want{error: `stage "static"`}},
		{name: "stage with a bad letter", in: "depth=Z", want: want{error: `min_score: depth: "Z" is not a letter from A to E`}},
		{name: "empty", in: "", want: want{error: "min_score"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseMinScore(tt.in)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.score, got)
		})
	}
}

func TestParseResolveDepth(t *testing.T) {
	t.Parallel()
	type want struct {
		depth ResolveDepth
		error string
	}
	tests := []struct {
		name string
		in   string
		want want
	}{
		{name: "zero", in: "0"},
		{name: "levels", in: "3", want: want{depth: ResolveDepth{Levels: 3}}},
		{name: "max", in: "max", want: want{depth: ResolveDepth{Max: true}}},
		{name: "max in upper case", in: "MAX", want: want{depth: ResolveDepth{Max: true}}},
		{name: "max in mixed case", in: "Max", want: want{depth: ResolveDepth{Max: true}}},
		{name: "negative", in: "-1", want: want{error: "resolve_depth: -1 is negative"}},
		{name: "word", in: "deep", want: want{error: `resolve_depth: "deep" is neither a number nor "max"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseResolveDepth(tt.in)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.depth, got)
		})
	}
}

func TestAnalyzeValidate(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
	}
	tests := []struct {
		name    string
		analyze Analyze
		want    want
	}{
		{name: "depth gate without depth", analyze: Analyze{MinScore: &MinScore{Depth: "C"}}, want: want{error: "min_score: a depth gate needs resolve_depth above 0"}},
		{name: "depth gate with max", analyze: Analyze{MinScore: &MinScore{Depth: "C"}, ResolveDepth: ResolveDepth{Max: true}}},
		{name: "depth gate with levels", analyze: Analyze{MinScore: &MinScore{Depth: "C"}, ResolveDepth: ResolveDepth{Levels: 1}}},
		{name: "overall gate", analyze: Analyze{MinScore: &MinScore{Overall: "B"}}},
		{name: "nothing", analyze: Analyze{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.analyze.Validate()
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			assert.NoError(t, err)
		})
	}
}
