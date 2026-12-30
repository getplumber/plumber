//go:build cli

package local

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoldenEncode(t *testing.T) {
	t.Parallel()
	count := 0
	require.NoError(t, filepath.WalkDir("testdata", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.Contains(path, "golden") || filepath.Ext(path) != ".yaml" {
			return err
		}
		count++
		want, err := os.ReadFile(path)
		require.NoError(t, err)
		g, err := readGolden(path)
		require.NoError(t, err)
		got, err := g.encode()
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got), path)
		return nil
	}))
	assert.Positive(t, count)
}

func TestGoldenWrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		text string
	}{
		{name: "empty"},
		{name: "one line", text: "it's \"quoted\": yes\n"},
		{name: "no newline at the end", text: "a\nb\nc"},
		{name: "blank lines at the start", text: "\n\na\nb\n"},
		{name: "blank lines at the end", text: "a\nb\n\n\n"},
		{name: "blank lines only", text: "\n\n\n"},
		{name: "indented first line", text: "    a\n  b\n"},
		{name: "spaces at the end of a line", text: "a  \n\t\nb\n"},
		{name: "colors", text: "\x1b[31ma\x1b[0m\nb\nc\n"},
		{name: "carriage return", text: "a\r\nb\r\n"},
		{name: "accents and arrows", text: "é → <b>\nb\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "new", "row.yaml")
			want := &golden{Command: "plumber version", Exit: 1, Stdout: tt.text, Stderr: tt.text, Files: map[string]string{"b.json": tt.text, "a.yaml": tt.text}}
			require.NoError(t, want.write(path))
			got, err := readGolden(path)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}
