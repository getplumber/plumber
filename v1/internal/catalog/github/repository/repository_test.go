package repository

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"repository.protection"}, got)
}
