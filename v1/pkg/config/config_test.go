package config

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		{name: "points", score: 80, want: want{json: `80`}},
		{name: "zero", score: 0, want: want{json: `0`}},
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
		{name: "number", json: `80`, want: want{score: 80}},
		{name: "zero", json: `0`, want: want{score: 0}},
		{name: "hundred", json: `100`, want: want{score: 100}},
		{name: "string", json: `" 80 "`, want: want{score: 80}},
		{name: "null", json: `null`},
		{name: "past 100", json: `101`, want: want{error: `"101" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "negative", json: `-1`, want: want{error: `"-1" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "decimal", json: `80.5`, want: want{error: `"80.5" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "grade", json: `"b"`, want: want{score: 71}},
		{name: "stages", json: `{"static": 90}`, want: want{error: "want a number from 0 to 100, or a letter from A to E"}},
		{name: "boolean", json: `true`, want: want{error: "want a number from 0 to 100, or a letter from A to E"}},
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

func TestMinScoreUnmarshalMapstructure(t *testing.T) {
	t.Parallel()
	type want struct {
		score MinScore
		error string
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "number from the file", value: 90, want: want{score: 90}},
		{name: "string from the flag", value: "70", want: want{score: 70}},
		{name: "map", value: map[string]any{"static": 90}, want: want{error: "want a number from 0 to 100, or a letter from A to E"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got MinScore
			err := got.UnmarshalMapstructure(tt.value)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.score, got)
		})
	}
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
		{name: "points", in: "80", want: want{score: 80}},
		{name: "spaces", in: " 71 ", want: want{score: 71}},
		{name: "zero", in: "0", want: want{score: 0}},
		{name: "hundred", in: "100", want: want{score: 100}},
		{name: "past 100", in: "101", want: want{error: `"101" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "negative", in: "-1", want: want{error: `"-1" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "decimal", in: "80.5", want: want{error: `"80.5" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "not a number", in: "Z", want: want{error: `"Z" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "grade", in: "B", want: want{score: 71}},
		{name: "lowercase grade", in: " e ", want: want{score: 0}},
		{name: "stages", in: "static=90", want: want{error: `"static=90" is not a number from 0 to 100, or a letter from A to E`}},
		{name: "empty", in: "", want: want{error: `"" is not a number from 0 to 100, or a letter from A to E`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseMinScore(tt.in)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.score, got)
		})
	}
}
