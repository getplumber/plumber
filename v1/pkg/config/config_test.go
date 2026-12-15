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
		{name: "stages", score: MinScore{Static: "A", Sanity: "C"}, want: want{json: `{"static": "A", "sanity": "C"}`}},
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
		{name: "stages", json: `{"static": "A", "depth": "C", "sanity": "B"}`, want: want{score: MinScore{Static: "A", Depth: "C", Sanity: "B"}}},
		{name: "null", json: `null`},
		{name: "neither", json: `3`, want: want{error: "min_score: neither a letter nor an object of stage letters: json: cannot unmarshal number into Go value of type map[string]string"}},
		{name: "letter past E", json: `"F"`, want: want{error: `min_score: "F" is not a letter from A to E`}},
		{name: "lowercase letter with spaces", json: `" b "`, want: want{score: MinScore{Overall: "B"}}},
		{name: "lowercase stage letter", json: `{"depth": "c"}`, want: want{score: MinScore{Depth: "C"}}},
		{name: "empty letter", json: `""`, want: want{error: `min_score: "" is not a letter from A to E`}},
		{name: "unknown stage", json: `{"statc": "A"}`, want: want{error: `min_score: unknown stage "statc" (want static, depth or sanity)`}},
		{name: "stage with an unknown letter", json: `{"depth": "A", "static": "Z"}`, want: want{error: `min_score: static: "Z" is not a letter from A to E`}},
		{name: "no stage", json: `{}`, want: want{error: "min_score: no stage given (want static, depth or sanity)"}},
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
