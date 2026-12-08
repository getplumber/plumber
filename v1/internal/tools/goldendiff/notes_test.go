package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The tables of these two tests are the notes themselves: one row per note,
// named after its key.

// TestNotes checks that every note has a text and names a golden of
// test/v1/local.
func TestNotes(t *testing.T) {
	t.Parallel()
	for key, note := range notes() {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			assert.NotEmpty(t, note, "the note for %s is empty", key)
			path := filepath.Join("..", "..", "..", "test", "v1", "local", "testdata", "golden", key+".yaml")
			assert.FileExists(t, path, "the note for %s names no golden", key)
		})
	}
}

// TestE2ENotes checks that every e2e note has a text and names a golden of
// test/v1/e2e.
func TestE2ENotes(t *testing.T) {
	t.Parallel()
	for key, note := range e2eNotes() {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			assert.NotEmpty(t, note, "the note for %s is empty", key)
			provider, row, _ := strings.Cut(key, "/")
			path := filepath.Join("..", "..", "..", "test", "v1", "e2e", "testdata", provider, "golden", row+".yaml")
			assert.FileExists(t, path, "the note for %s names no golden", key)
		})
	}
}
