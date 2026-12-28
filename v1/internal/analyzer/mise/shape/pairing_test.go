package shape

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestPair(t *testing.T) {
	t.Parallel()
	c := misetest.Config("mise.toml")
	by := misetest.Config(".mise.toml")
	by.Settings = model.Settings{Lockfile: new(false), Plumber: model.SettingsFacts{LockfileLine: 2}}
	c.Lockfile.SetBy = []*document.Config{by}
	set := []SetBy{{Path: ".mise.toml", Line: 2}}
	assert.Equal(t, Pairing{Path: "mise.toml", Lockfile: PairedLockfile{Path: "mise.lock", Known: true}, Settings: set}, Pair(c))
	assert.True(t, Pair(misetest.Config("mise.local.toml")).Local)
}
