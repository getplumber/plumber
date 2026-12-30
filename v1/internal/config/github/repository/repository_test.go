package repository

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestRepository(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"protection"}, configtest.Keys[Repository]())
}

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	for field, ctl := range reflect.ValueOf(got).Fields() {
		assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", field.Name)
	}
	got.Protection.Branches.NamePatterns[0] = "changed"
	assert.Equal(t, "main", Default().Protection.Branches.NamePatterns[0], "each call returns new lists")
}
