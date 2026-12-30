package policyinput

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestPair(t *testing.T) {
	t.Parallel()
	c := misetest.Config("app/mise.ci.toml")
	by := misetest.Config(".mise.toml")
	by.Settings = model.Settings{Lockfile: new(false), Plumber: model.SettingsFacts{LockfileLine: 2}}
	c.Locked = true
	c.Lockfile.SetBy = []*document.Config{by}
	set := []SetBy{{Path: ".mise.toml", Line: 2}}
	assert.Equal(t, Pairing{Path: "app/mise.ci.toml", Lockfile: PairedLockfile{Path: "mise.ci.lock", Known: true}, Settings: set, Project: "app", Environment: "ci", LockedMode: true}, Pair(c))
	assert.True(t, Pair(misetest.Config("mise.local.toml")).Local)
}
