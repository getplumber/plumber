package configuration

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gobwas/glob"
)

// MiseConfig is the top-level `mise:` block of .plumber.yaml. It does not
// depend on the provider: the same block applies whether the repository
// is on GitHub or GitLab. It drives the mise-en-place control. A missing
// block, or `enabled: false`, turns it off: nothing is scanned and
// nothing is reported.
type MiseConfig struct {
	// Enabled turns mise checks off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// Required reports a repository with no mise config (ISSUE-1010).
	// A .tool-versions file alone does not count: it is asdf's file.
	Required bool `yaml:"required,omitempty"`

	// Lockfile checks that every mise config has a committed, up to date
	// lockfile with checksums. An absent block does not run.
	Lockfile *MiseLockfileCheckConfig `yaml:"lockfile,omitempty"`

	// Versions checks that no tool request uses a forbidden version
	// ("latest", "lts", "nightly", ...). An absent block does not run.
	Versions *MiseVersionsCheckConfig `yaml:"versions,omitempty"`

	// Sources checks where tools are fetched from: their backend, the
	// settings that redirect fetching, and the tool options that change
	// the download location. An absent block does not run.
	Sources *MiseSourcesCheckConfig `yaml:"sources,omitempty"`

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
	if err := rejectUnknownKeys(unmarshal, "mise", "enabled", "required", "lockfile", "versions", "sources", "exemptPackages", "exemptPaths"); err != nil {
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

// AnyCheckEnabled reports whether at least one mise check is on: a check
// block, or `required`. An enabled mise block with none asserts nothing.
func (c *MiseConfig) AnyCheckEnabled() bool {
	return c != nil && (c.Required || c.LockfileCheckEnabled() || c.VersionsCheckEnabled() || c.SourcesCheckEnabled())
}

// LockfileCheckEnabled reports whether the lockfile check runs: its block
// is present and does not say enabled: false.
func (c *MiseConfig) LockfileCheckEnabled() bool {
	return c != nil && c.Lockfile != nil && (c.Lockfile.Enabled == nil || *c.Lockfile.Enabled)
}

// VersionsCheckEnabled reports whether the versions check runs: its block
// is present and does not say enabled: false.
func (c *MiseConfig) VersionsCheckEnabled() bool {
	return c != nil && c.Versions != nil && (c.Versions.Enabled == nil || *c.Versions.Enabled)
}

// SourcesCheckEnabled reports whether the sources check runs: its block
// is present and does not say enabled: false.
func (c *MiseConfig) SourcesCheckEnabled() bool {
	return c != nil && c.Sources != nil && (c.Sources.Enabled == nil || *c.Sources.Enabled)
}

// MiseLockfileCheckConfig configures the mise lockfile check.
type MiseLockfileCheckConfig struct {
	// Enabled turns the check off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// RequireChecksums reports a locked download that has no checksum.
	// Defaults to true: only an explicit false turns it off.
	RequireChecksums *bool `yaml:"requireChecksums,omitempty"`

	// RequireProvenance lists backends (globs allowed, e.g. "aqua:*")
	// whose locked downloads must record a provenance (ISSUE-1006).
	RequireProvenance []string `yaml:"requireProvenance,omitempty"`

	// TrustedProvenance lists the provenance kinds a locked download may
	// record (ISSUE-1005). Nil (the key is absent) means
	// DefaultTrustedProvenance; an empty list trusts no kind. A pointer, so
	// an empty list survives a YAML round trip (omitempty drops an empty
	// slice, which would read back as absent and trust every kind).
	TrustedProvenance *[]string `yaml:"trustedProvenance,omitempty"`

	// RequiredPlatforms lists the platforms (e.g. "linux-x64") every tool
	// that locks downloads must lock.
	RequiredPlatforms []string `yaml:"requiredPlatforms,omitempty"`

	// MinimumLockfileVersion is the oldest accepted lockfile_version.
	MinimumLockfileVersion *int `yaml:"minimumLockfileVersion,omitempty"`
}

// UnmarshalYAML rejects unknown lockfile check keys.
func (c *MiseLockfileCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.lockfile",
		"enabled", "requireChecksums", "requireProvenance", "trustedProvenance", "requiredPlatforms", "minimumLockfileVersion"); err != nil {
		return err
	}
	type plain MiseLockfileCheckConfig
	return unmarshal((*plain)(c))
}

// DefaultTrustedProvenance is every provenance kind mise records in a
// lockfile.
var DefaultTrustedProvenance = []string{"slsa", "github-attestations", "cosign", "minisign"}

// TrustedProvenanceOrDefault returns TrustedProvenance, or
// DefaultTrustedProvenance when it is unset.
func (c *MiseLockfileCheckConfig) TrustedProvenanceOrDefault() []string {
	if c == nil || c.TrustedProvenance == nil {
		return slices.Clone(DefaultTrustedProvenance)
	}
	if *c.TrustedProvenance == nil {
		return []string{}
	}
	return *c.TrustedProvenance
}

// MiseVersionsCheckConfig configures the mise versions check.
type MiseVersionsCheckConfig struct {
	// Enabled turns the check off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// ForbiddenVersions lists version requests a tool must not use, globs
	// allowed (e.g. "latest", "lts/*").
	ForbiddenVersions []string `yaml:"forbiddenVersions,omitempty"`
}

// UnmarshalYAML rejects unknown versions check keys.
func (c *MiseVersionsCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.versions", "enabled", "forbiddenVersions"); err != nil {
		return err
	}
	type plain MiseVersionsCheckConfig
	if err := unmarshal((*plain)(c)); err != nil {
		return err
	}
	return validateGlobs("mise.versions.forbiddenVersions", c.ForbiddenVersions)
}

// MiseSourcesCheckConfig configures the mise sources check.
type MiseSourcesCheckConfig struct {
	// Enabled turns the check off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// AuthorizedSources lists the backends tools may come from, globs
	// allowed (e.g. "core:*", "aqua:*", "github:my-org/*").
	AuthorizedSources []string `yaml:"authorizedSources,omitempty"`

	// AuthorizedRegistries lists the URLs the redirecting settings
	// (url_replacements targets, aqua registries, mirrors) may point at,
	// globs allowed.
	AuthorizedRegistries []string `yaml:"authorizedRegistries,omitempty"`
}

// UnmarshalYAML rejects unknown sources check keys and invalid globs.
func (c *MiseSourcesCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.sources", "enabled", "authorizedSources", "authorizedRegistries"); err != nil {
		return err
	}
	type plain MiseSourcesCheckConfig
	if err := unmarshal((*plain)(c)); err != nil {
		return err
	}
	if err := validateGlobs("mise.sources.authorizedSources", c.AuthorizedSources); err != nil {
		return err
	}
	return validateGlobs("mise.sources.authorizedRegistries", c.AuthorizedRegistries)
}

// validateGlobs rejects a pattern the Rego rules cannot match. They use
// glob.match, which fails on a bad pattern and then matches nothing, so a
// typo would silently change what the check passes. Each pattern is
// compiled the same way (no separator).
func validateGlobs(where string, patterns []string) error {
	for _, p := range patterns {
		if _, err := glob.Compile(p); err != nil {
			return fmt.Errorf("invalid pattern %q in %s: %w", p, where, err)
		}
	}
	return nil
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
