package ir

// MiseScan is the mise view of a repository, read from the local
// checkout by packagemanager/mise. The policies of mise-en-place read it
// as input.pipeline.mise. A mise file that cannot be read stops the run
// before the policies (mise.ReadError), so the scan holds readable files
// only.
type MiseScan struct {
	// Configs lists every committed mise config file, in path order.
	Configs []MiseConfig `json:"configs,omitempty"`
	// ToolVersions lists the tools declared in a .tool-versions file that
	// no mise config of the same directory declares. mise never locks
	// .tool-versions, so these tools are never pinned by a lockfile.
	// Read only when the lockfile check runs.
	ToolVersions []MiseToolVersionsEntry `json:"toolVersions,omitempty"`
	// LocalConfigs lists the mise local configs (mise.local.toml, ...)
	// committed to the repository (git tracks them), outside exemptPaths.
	LocalConfigs []string `json:"localConfigs,omitempty"`
	// Projects lists every mise project directory (one holding a config
	// mise loads by default) with the tasks mise offers there, in
	// directory order.
	Projects []MiseProject `json:"projects,omitempty"`
}

// MiseProject is a directory holding at least one mise config.
type MiseProject struct {
	// Dir is the project directory, relative to the repository root
	// ("" for the root).
	Dir string `json:"dir"`
	// Path is the project's config the findings point at.
	Path string `json:"path"`
	// Tasks lists the tasks mise offers in the project: its own and those
	// of every parent directory's configs, sorted by name.
	Tasks []MiseTask `json:"tasks,omitempty"`
	// UnreadIncludes lists the task_config.includes entries, of the
	// project or a parent, that Plumber cannot read from the checkout:
	// remote includes (git::, oci::, zip::), templates and paths outside
	// the repository. Their tasks are not in Tasks.
	UnreadIncludes []string `json:"unreadIncludes,omitempty"`
}

// MiseTask is one task: a [tasks.<name>] table, an entry of a TOML task
// file, or an executable file of a task directory.
type MiseTask struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	// Source is the file that declares the task.
	Source string `json:"source"`
}

// MiseConfig is one mise config file (mise.toml, .config/mise/config.toml,
// a conf.d fragment, mise.<env>.toml, ...).
type MiseConfig struct {
	// Path is the config file, relative to the repository root.
	Path string `json:"path"`
	// Lockfile is the lockfile mise writes this config's tools to.
	Lockfile MiseLockfile `json:"lockfile"`
	// LockfileDisabled is true when lockfiles are off for this config:
	// it sets `[settings] lockfile = false`, or inherits it from a config
	// of a parent directory (LockfileDisabledBy).
	LockfileDisabled bool `json:"lockfileDisabled,omitempty"`
	// LockfileDisabledBy is the config that turns lockfiles off when this
	// config inherits the setting; empty when it sets it itself.
	LockfileDisabledBy string `json:"lockfileDisabledBy,omitempty"`
	// LockfileUnknown is true for a subproject config when a root config
	// cannot be read: its `[monorepo] lockfile` setting decides whether
	// the subproject locks into its own lockfile or the root one, so the
	// pairing is unknown and the lockfile is not judged. This only
	// happens when the root config is under exemptPaths: otherwise the
	// unreadable root stops the run.
	LockfileUnknown bool `json:"lockfileUnknown,omitempty"`
	// Tools lists the tool requests of the config's [tools] table.
	Tools []MiseTool `json:"tools,omitempty"`
	// SourceSettings lists the [settings] that redirect where mise fetches
	// from (url_replacements targets, aqua registries, mirrors), one entry
	// per URL, sorted.
	SourceSettings []MiseSetting `json:"sourceSettings,omitempty"`
	// Local is true for a *.local.toml file. mise loads it when it is
	// committed, so the sources and versions checks judge it; the
	// lockfile check does not, since it is meant to be personal.
	Local bool `json:"local,omitempty"`
}

// MiseSetting is one value of a mise setting.
type MiseSetting struct {
	// Name is the setting's dotted name ("aqua.registries"),
	// "plugins.<name>" for a [plugins] entry, "env.<VAR>" for an [env]
	// index variable.
	Name string `json:"name"`
	// Value is one URL or path the setting points at.
	Value string `json:"value"`
}

// MiseToolOption is one tool option that changes where mise downloads the
// tool from (api_url, url, platforms.<os-arch>.url).
type MiseToolOption struct {
	Name  string `json:"name"`
	Value string `json:"value"`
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
	// SourceOptions lists the options of the tool's key or table that
	// change where it is downloaded from, sorted by name.
	SourceOptions []MiseToolOption `json:"sourceOptions,omitempty"`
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
