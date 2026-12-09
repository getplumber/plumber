package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNotes(t *testing.T) {
	t.Parallel()
	for key, note := range notes() {
		assert.NotEmpty(t, note, "the note of %s", key)
	}
}
