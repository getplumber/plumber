package ir

// MiseScan is the mise view of a repository, read from the local
// checkout by packagemanager/mise. The policies under
// packageManagersMustBeCompliant read it as input.pipeline.mise.
type MiseScan struct {
	// Configs lists every committed mise config file, in path order.
	Configs []MiseConfig `json:"configs,omitempty"`
	// ToolVersions lists the tools declared in a .tool-versions file that
	// no mise config of the same directory declares. mise never locks
	// .tool-versions, so these tools are never pinned by a lockfile.
	ToolVersions []MiseToolVersionsEntry `json:"toolVersions,omitempty"`
	// UnreadableFiles lists the mise files that exist but could not be
	// read or parsed (or are not regular files). Each one fails closed
	// with ISSUE-1009; the readable configs are still judged.
	UnreadableFiles []string `json:"unreadableFiles,omitempty"`
}

// MiseConfig is one mise config file (mise.toml, .config/mise/config.toml,
// a conf.d fragment, mise.<env>.toml, ...).
type MiseConfig struct {
	// Path is the config file, relative to the repository root.
	Path string `json:"path"`
	// Lockfile is the lockfile mise writes this config's tools to.
	Lockfile MiseLockfile `json:"lockfile"`
	// LockfileDisabled is true when the config sets
	// `[settings] lockfile = false`.
	LockfileDisabled bool `json:"lockfileDisabled,omitempty"`
	// LockfileUnknown is true for a subproject config when a root config
	// cannot be read: its `[monorepo] lockfile` setting decides whether
	// the subproject locks into its own lockfile or the root one, so the
	// pairing is unknown and the lockfile is not judged (the root's
	// ISSUE-1009 already fails the control).
	LockfileUnknown bool `json:"lockfileUnknown,omitempty"`
	// Tools lists the tool requests of the config's [tools] table.
	Tools []MiseTool `json:"tools,omitempty"`
}

// MiseLockfile is the lockfile a config pairs with.
type MiseLockfile struct {
	// Path is where the lockfile is expected, relative to the repository
	// root, whether or not it exists.
	Path string `json:"path"`
	// Present is true when the lockfile exists and was parsed.
	Present bool `json:"present"`
	// Version is the file's lockfile_version, 0 when absent (format 0
	// has no field).
	Version int `json:"version"`
}

// MiseTool is one tool request from a config's [tools] table. A tool
// declared with several versions (an array) yields one MiseTool per
// version.
type MiseTool struct {
	// Name is the tool key without its bracketed options
	// ("node", "aqua:jqlang/jq").
	Name string `json:"name"`
	// Request is the version request as written ("24", "latest").
	Request string `json:"request"`
	// Unreadable is set when the request cannot be read statically (a
	// template, no version); it says why. The tool is then never matched
	// to a lock entry.
	Unreadable string `json:"unreadable,omitempty"`
	// Locked is the lock entry whose specifiers contain Request; nil when
	// none does, the lockfile is missing, or its format (0) has no
	// specifiers.
	Locked *MiseLockEntry `json:"locked,omitempty"`
}

// MiseLockEntry is one [[tools.<name>]] entry of a mise.lock.
type MiseLockEntry struct {
	Version   string             `json:"version"`
	Backend   string             `json:"backend,omitempty"`
	Platforms []MiseLockPlatform `json:"platforms,omitempty"`
}

// MiseLockPlatform is one "platforms.<os-arch>" table of a lock entry.
type MiseLockPlatform struct {
	// Platform is the os-arch key ("linux-x64", "macos-arm64").
	Platform string `json:"platform"`
	// URL is the download URL (url, or url_api when only that is set).
	URL string `json:"url,omitempty"`
	// Checksum is "<algorithm>:<hex>", empty when not recorded.
	Checksum string `json:"checksum,omitempty"`
	// Provenance names the recorded provenance (slsa, cosign, minisign,
	// github-attestations), empty when not recorded.
	Provenance string `json:"provenance,omitempty"`
}

// MiseToolVersionsEntry is a tool declared in a .tool-versions file and
// in no mise config of the same directory.
type MiseToolVersionsEntry struct {
	// Path is the .tool-versions file, relative to the repository root.
	Path string `json:"path"`
	Name string `json:"name"`
}

// MiseOrNil returns the mise scan, nil on a nil pipeline or when the
// collector did not run.
func (p *NormalizedPipeline) MiseOrNil() *MiseScan {
	if p == nil {
		return nil
	}
	return p.Mise
}
