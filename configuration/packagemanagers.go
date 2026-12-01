package configuration

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// MiseConfig is the top-level `mise:` block of .plumber.yaml. It does not
// depend on the provider: the same block applies whether the repository
// is on GitHub or GitLab. It drives the packageManagersMustBeCompliant
// control. A missing block, or `enabled: false`, turns it off: nothing is
// scanned and nothing is reported.
type MiseConfig struct {
	// Enabled turns mise checks off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// Lockfile checks that every mise config has a committed, up to date
	// lockfile with checksums. An absent block does not run.
	Lockfile *MiseLockfileCheckConfig `yaml:"lockfile,omitempty"`

	// ExemptPackages lists tool keys exempted from every mise check
	// (globs allowed, e.g. "aqua:my-org/*").
	ExemptPackages []string `yaml:"exemptPackages,omitempty"`

	// ExemptPaths lists repository paths whose mise files are not checked
	// (globs with `/` as separator, e.g. "examples/**"), for example
	// fixtures that leave a lockfile out on purpose.
	ExemptPaths []string `yaml:"exemptPaths,omitempty"`
}

// UnmarshalYAML rejects unknown mise keys.
func (c *MiseConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise", "enabled", "lockfile", "exemptPackages", "exemptPaths"); err != nil {
		return err
	}
	type plain MiseConfig
	return unmarshal((*plain)(c))
}

// IsEnabled reports whether mise is checked: the block is present and does
// not say enabled: false.
func (c *MiseConfig) IsEnabled() bool {
	return c != nil && (c.Enabled == nil || *c.Enabled)
}

// AnyCheckEnabled reports whether at least one mise check block is on.
// An enabled mise block with no check on asserts nothing.
func (c *MiseConfig) AnyCheckEnabled() bool {
	return c.LockfileCheckEnabled()
}

// LockfileCheckEnabled reports whether the lockfile check runs: its block
// is present and does not say enabled: false.
func (c *MiseConfig) LockfileCheckEnabled() bool {
	return c != nil && c.Lockfile != nil && (c.Lockfile.Enabled == nil || *c.Lockfile.Enabled)
}

// MiseLockfileCheckConfig configures the mise lockfile check.
type MiseLockfileCheckConfig struct {
	// Enabled turns the check off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// RequireChecksums reports a locked download that has no checksum.
	// Defaults to true: only an explicit false turns it off.
	RequireChecksums *bool `yaml:"requireChecksums,omitempty"`

	// RequireProvenance lists backends (globs allowed, e.g. "aqua:*")
	// whose locked downloads must record a provenance.
	RequireProvenance []string `yaml:"requireProvenance,omitempty"`

	// RequiredPlatforms lists the platforms (e.g. "linux-x64") every tool
	// that locks downloads must lock.
	RequiredPlatforms []string `yaml:"requiredPlatforms,omitempty"`

	// MinimumLockfileVersion is the oldest accepted lockfile_version.
	MinimumLockfileVersion *int `yaml:"minimumLockfileVersion,omitempty"`
}

// UnmarshalYAML rejects unknown lockfile check keys.
func (c *MiseLockfileCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.lockfile",
		"enabled", "requireChecksums", "requireProvenance", "requiredPlatforms", "minimumLockfileVersion"); err != nil {
		return err
	}
	type plain MiseLockfileCheckConfig
	return unmarshal((*plain)(c))
}

// rejectUnknownKeys decodes the node as a map and fails on any key not in
// allowed. A null or non-map node is left to the typed decode.
func rejectUnknownKeys(unmarshal func(any) error, where string, allowed ...string) error {
	var raw map[string]any
	if err := unmarshal(&raw); err != nil {
		return nil //nolint:nilerr // not a map: the typed decode reports it
	}
	var unknown []string
	for k := range raw {
		if !slices.Contains(allowed, k) {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return fmt.Errorf("unknown key(s) %s in %s; valid keys: %s",
		strings.Join(quoteAll(unknown), ", "), where, strings.Join(allowed, ", "))
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
