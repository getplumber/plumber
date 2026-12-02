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

	// Tasks checks that every mise project declares the required tasks.
	// An absent block does not run.
	Tasks *MiseTasksCheckConfig `yaml:"tasks,omitempty"`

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
	if err := rejectUnknownKeys(unmarshal, "mise", "enabled", "required", "lockfile", "versions", "sources", "tasks", "exemptPackages", "exemptPaths"); err != nil {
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
	return c != nil && (c.Required || c.LockfileCheckEnabled() || c.VersionsCheckEnabled() || c.SourcesCheckEnabled() || c.TasksCheckEnabled())
}

// TasksCheckEnabled reports whether the tasks check runs: its block is
// present and does not say enabled: false.
func (c *MiseConfig) TasksCheckEnabled() bool {
	return c != nil && c.Tasks != nil && (c.Tasks.Enabled == nil || *c.Tasks.Enabled)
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

	// TrustedTools lists the tools that may be installed, matched against
	// the tool's full mise name: its key when it names a backend
	// ("aqua:jqlang/jq"), the backend its lock entry records for a
	// shorthand ("terraform" -> "aqua:hashicorp/terraform"). Globs allowed
	// ("core:*", "github:my-org/*"). ISSUE-1013.
	TrustedTools []string `yaml:"trustedTools,omitempty"`

	// TrustedRegistries lists the download URLs mise.lock may record,
	// globs allowed ("https://github.com/*"). Nil (the key is absent)
	// leaves the URLs unchecked; an empty list trusts none. A pointer, so
	// an empty list survives a YAML round trip. ISSUE-1014.
	TrustedRegistries *[]string `yaml:"trustedRegistries,omitempty"`

	// TrustedReplacement lists the URLs a `url_replacements` entry may
	// send downloads to, globs allowed. Absent or empty trusts none.
	// ISSUE-1015.
	TrustedReplacement []string `yaml:"trustedReplacement,omitempty"`

	// TrustedOptions lists the URLs a tool option (api_url, url,
	// platforms.<p>.url, pip indexes) may point at, globs allowed. Absent
	// or empty trusts none. ISSUE-1016.
	TrustedOptions []string `yaml:"trustedOptions,omitempty"`
}

// TrustedRegistriesList returns TrustedRegistries and whether it is set.
func (c *MiseSourcesCheckConfig) TrustedRegistriesList() ([]string, bool) {
	if c == nil || c.TrustedRegistries == nil {
		return nil, false
	}
	if *c.TrustedRegistries == nil {
		return []string{}, true
	}
	return *c.TrustedRegistries, true
}

// UnmarshalYAML rejects unknown sources check keys and invalid globs.
func (c *MiseSourcesCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.sources", "enabled", "trustedTools", "trustedRegistries", "trustedReplacement", "trustedOptions"); err != nil {
		return err
	}
	type plain MiseSourcesCheckConfig
	if err := unmarshal((*plain)(c)); err != nil {
		return err
	}
	registries, _ := c.TrustedRegistriesList()
	for _, l := range []struct {
		key      string
		patterns []string
	}{
		{"mise.sources.trustedTools", c.TrustedTools},
		{"mise.sources.trustedRegistries", registries},
		{"mise.sources.trustedReplacement", c.TrustedReplacement},
		{"mise.sources.trustedOptions", c.TrustedOptions},
	} {
		if err := validateGlobs(l.key, l.patterns); err != nil {
			return err
		}
	}
	return nil
}

// MiseTasksCheckConfig configures the mise tasks check. The requirement is
// written like pipelineMustIncludeComponent's: a boolean expression
// (`required: lint AND test AND (scan OR security-scan)`) or the same
// groups written out (`requiredGroups`), never both. Each entry is a task
// name or alias, globs allowed (`lint:*`).
type MiseTasksCheckConfig struct {
	// Enabled turns the check off when false. A present block is enabled.
	Enabled *bool `yaml:"enabled,omitempty"`

	// Required is the boolean expression of required tasks.
	Required string `yaml:"required,omitempty"`

	// RequiredGroups is the requirement in DNF: the outer list is OR, each
	// inner list is AND.
	RequiredGroups [][]string `yaml:"requiredGroups,omitempty"`
}

// UnmarshalYAML rejects unknown tasks check keys, a requirement that does
// not parse or is missing, and invalid globs.
func (c *MiseTasksCheckConfig) UnmarshalYAML(unmarshal func(any) error) error {
	if err := rejectUnknownKeys(unmarshal, "mise.tasks", "enabled", "required", "requiredGroups"); err != nil {
		return err
	}
	type plain MiseTasksCheckConfig
	if err := unmarshal((*plain)(c)); err != nil {
		return err
	}
	if c.Enabled != nil && !*c.Enabled {
		return nil
	}
	groups, err := c.ResolvedRequiredGroups()
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return fmt.Errorf("mise.tasks: set 'required' or 'requiredGroups'")
	}
	for _, g := range groups {
		if len(g) == 0 {
			return fmt.Errorf("mise.tasks: requiredGroups holds an empty group, which no project can satisfy")
		}
		if err := validateGlobs("mise.tasks", g); err != nil {
			return err
		}
	}
	return nil
}

// ResolvedRequiredGroups returns the requirement as DNF groups.
func (c *MiseTasksCheckConfig) ResolvedRequiredGroups() ([][]string, error) {
	if c == nil {
		return nil, nil
	}
	return resolveRequiredGroups("mise.tasks", c.Required, c.RequiredGroups)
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
