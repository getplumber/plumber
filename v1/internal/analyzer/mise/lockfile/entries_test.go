package lockfile

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
)

func TestLockedEntries(t *testing.T) {
	t.Parallel()
	locked := model.LockfileTool{
		Version: "24.1.0", Backend: "core:node", Specifiers: []string{"24"}, UnsupportedPlatforms: []string{"windows-x64"}, Plumber: model.LockfileToolFacts{Line: 3},
		Platforms: []model.Platform{{Name: "linux-x64", URL: "u", URLAPI: "api", Checksum: "c", Plumber: model.PlatformFacts{ProvenanceKinds: []string{"slsa"}, Line: 5}}, {Name: "macos-arm64", URLAPI: "api", Plumber: model.PlatformFacts{Line: 7}}},
	}
	configs, lockfiles := lockedEntries(&document.Document{
		Configs: []*document.Config{
			misetest.Unread("b/mise.toml"),
			misetest.Config("mise.toml", model.Tool{Name: "nodejs", Version: "24", OS: []string{"linux"}}, model.Tool{Name: "node", Version: "24"}, model.Tool{Name: "jq", Version: "1"}),
		},
		Lockfiles: map[string]*model.Lockfile{"mise.lock": {Tools: map[string][]model.LockfileTool{"node": {locked}}}},
	})
	assert.Equal(t, []installingConfig{{
		Path: "mise.toml", Lockfile: policyinput.PairedLockfile{Path: "mise.lock", Known: true}, Settings: []policyinput.SetBy{},
		Tools: []installedTool{{Name: "nodejs", OS: []osSelector{{Name: "linux"}}, Entry: "node 24"}, {Name: "node", OS: []osSelector{}, Entry: "node 24"}, {Name: "jq", OS: []osSelector{}}},
	}}, configs)
	assert.Equal(t, map[string]map[string]entry{"mise.lock": {"node 24": {
		Name: "node", Version: "24.1.0", Backend: "core:node", Line: 3, UnsupportedPlatforms: []string{"windows-x64"},
		Platforms: []lockedPlatform{
			{Name: "linux-x64", URL: "u", Checksum: "c", Provenance: []string{"slsa"}, Line: 5},
			{Name: "macos-arm64", URL: "api", Provenance: []string{}, Line: 7},
		},
	}}}, lockfiles)
}

func TestMergedEntry(t *testing.T) {
	t.Parallel()
	got := mergedEntry("age", []model.LockfileTool{
		{Version: "1", Backend: "b", Platforms: []model.Platform{{Name: "linux-x64", Plumber: model.PlatformFacts{Line: 2}}}, Plumber: model.LockfileToolFacts{Line: 1}},
		{Version: "2", Platforms: []model.Platform{{Name: "macos-arm64", Plumber: model.PlatformFacts{Line: 6}}}, UnsupportedPlatforms: []string{"windows-x64"}, Plumber: model.LockfileToolFacts{Line: 5}},
	})
	assert.Equal(t, entry{
		Name: "age", Version: "1", Backend: "b", Line: 1, UnsupportedPlatforms: []string{"windows-x64"},
		Platforms: []lockedPlatform{{Name: "linux-x64", Provenance: []string{}, Line: 2}, {Name: "macos-arm64", Provenance: []string{}, Line: 6}},
	}, got)
}

func TestSelectors(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []osSelector{}, selectors(nil))
	assert.Equal(t, []osSelector{{Name: "macos", Arch: "arm64"}, {Name: "windows", Arch: "x64"}, {Name: "linux"}}, selectors([]string{"darwin/aarch64", "win/amd64", "linux"}))
}
