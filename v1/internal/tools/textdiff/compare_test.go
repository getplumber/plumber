package textdiff

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	type want struct {
		changed, added, same, onlyV0 []string
	}
	tests := []struct {
		name   string
		v0, v1 map[string]int
		want   want
	}{
		{name: "nothing"},
		{
			name: "one of each, sorted",
			v0:   map[string]int{"same": 1, "changed": 1, "gone-b": 1, "gone-a": 1},
			v1:   map[string]int{"same": 1, "changed": 2, "new": 1},
			want: want{
				changed: []string{"changed"},
				added:   []string{"new"},
				same:    []string{"same"},
				onlyV0:  []string{"gone-a", "gone-b"},
			},
		},
		{name: "v1 only", v1: map[string]int{"b": 1, "a": 1}, want: want{added: []string{"a", "b"}}},
		{name: "v0 only", v0: map[string]int{"b": 1, "a": 1}, want: want{onlyV0: []string{"a", "b"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			changed, added, same, onlyV0 := Classify(tt.v0, tt.v1, func(a, b int) bool { return a == b })
			assert.Equal(t, tt.want, want{changed: changed, added: added, same: same, onlyV0: onlyV0})
		})
	}
}

func TestCheckNotes(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		keys  []string
		notes map[string]string
		want  want
	}{
		{name: "nothing to note", want: want{error: assert.NoError}},
		{
			name:  "a note for each key",
			keys:  []string{"a", "b"},
			notes: map[string]string{"a": "x", "b": "y"},
			want:  want{error: assert.NoError},
		},
		{
			name:  "missing notes, in the order of the keys",
			keys:  []string{"b", "a", "c"},
			notes: map[string]string{"a": "x"},
			want:  want{error: errorEquals("notes.go: add a note for [b c], remove the note for []")},
		},
		{
			name:  "empty note",
			keys:  []string{"a"},
			notes: map[string]string{"a": ""},
			want:  want{error: errorEquals("notes.go: add a note for [a], remove the note for []")},
		},
		{
			name:  "stale notes, sorted",
			keys:  []string{"a"},
			notes: map[string]string{"a": "x", "z": "y", "m": "y"},
			want:  want{error: errorEquals("notes.go: add a note for [], remove the note for [m z]")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.want.error(t, CheckNotes(tt.keys, tt.notes))
		})
	}
}

// errorEquals returns an assertion that the error message is msg.
func errorEquals(msg string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, msg, msgAndArgs...)
	}
}
