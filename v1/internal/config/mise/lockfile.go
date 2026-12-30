package mise

import "github.com/getplumber/plumber/v1/internal/config/control"

type Lockfile struct {
	control.Toggle

	Committed control.Toggle `json:"committed"`

	LockedTools control.Toggle `json:"locked_tools"`

	Checksums control.Toggle `json:"checksums"`

	Provenance Provenance `json:"provenance"`

	Platforms Platforms `json:"platforms"`

	Format Format `json:"format"`
}

type Provenance struct {
	control.Toggle

	Required []string `json:"required"`

	Trusted []string `json:"trusted"`
}

type Platforms struct {
	control.Toggle

	Required []string `json:"required"`
}

type Format struct {
	control.Toggle

	MinimumVersion int `json:"minimum_version"`
}

func defaultLockfile() Lockfile {
	on := control.Toggle{Enabled: true}
	return Lockfile{
		Toggle:      on,
		Committed:   on,
		LockedTools: on,
		Checksums:   on,
		Provenance: Provenance{
			Enabled:  true,
			Required: []string{},
			Trusted:  []string{"slsa", "github-attestations", "cosign", "minisign"},
		},
		Platforms: Platforms{Enabled: true, Required: []string{}},
		Format:    Format{Enabled: true},
	}
}

func lockfile() control.Control {
	return control.Control{
		Name:        "lockfile",
		Description: "The mise lockfiles, which pin what every tool request installs.",
		Issues: []control.Issue{
			{
				Code:        "MISE-LOCKFILE-1",
				OldCode:     "ISSUE-1001",
				Setting:     "committed",
				Severity:    control.SeverityHigh,
				Title:       "mise: tools are declared and the lockfile is not committed",
				Fix:         "set lockfile = true, run mise lock, and commit mise.lock",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A mise config file declares tools in `[tools]`, but the lockfile mise writes them to (`mise.lock`, or `mise.<env>.lock` for `mise.<env>.toml`) is not committed. Without it, every `mise install` resolves versions and download URLs at install time, so CI can install a different build than the one that was reviewed, and nothing checks the downloaded bytes against a recorded checksum.",
				Remediation: "Turn lockfiles on with `[settings] lockfile = true` in the config, run `mise lock`, and commit the lockfile. Install in CI with `mise install --locked` (or `jdx/mise-action`, which adds it when a lockfile exists).",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-2",
				OldCode:     "ISSUE-1002",
				Setting:     "committed",
				Severity:    control.SeverityHigh,
				Title:       "mise: lockfiles are turned off",
				Fix:         "remove lockfile = false, run mise lock, and commit mise.lock",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A mise config sets `[settings] lockfile = false`. mise then never reads or writes a lockfile for the project, so tool versions and downloads are resolved at install time on every machine and in CI.",
				Remediation: "Remove `lockfile = false` (or set it to `true`), run `mise lock`, and commit the lockfile.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-3",
				OldCode:     "ISSUE-1003",
				Setting:     "locked_tools",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool is not locked",
				Fix:         "run mise lock, and commit mise.lock",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A tool request in a mise config has no entry in the lockfile whose `specifiers` contain that request: the lockfile is stale or incomplete, so mise resolves the tool at install time. The same finding is raised when Plumber cannot read the request statically (a template value) or when the lockfile uses format 0, which records no `specifiers`: Plumber cannot prove the tool is locked, so it does not pass it.",
				Remediation: "Run `mise lock` and commit the updated lockfile. For a format 0 lockfile, run `mise lock --upgrade` to move it to the current format. Replace a templated version with a literal one, or list the tool in `mise.exempt_packages` if the exception is intentional.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-4",
				OldCode:     "ISSUE-1009",
				Setting:     "locked_tools",
				Severity:    control.SeverityMedium,
				Title:       "mise: a tool is declared in asdf's .tool-versions",
				Fix:         "move the tool to mise.toml, run mise lock, and commit both files",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A tool is declared in a `.tool-versions` file and in no mise config of the same directory. mise reads `.tool-versions` but never locks it, so the tool's version and download are resolved at install time.",
				Remediation: "Move the tool to the `[tools]` table of `mise.toml`, run `mise lock`, and commit the lockfile.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-5",
				OldCode:     "ISSUE-1004",
				Setting:     "checksums",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool is locked without a checksum",
				Fix:         "run mise lock, or use a backend that publishes checksums",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A platform entry of `mise.lock` records a download URL but no `checksum`. mise then cannot verify that the bytes it downloads are the ones that were locked, so a release asset replaced upstream (a re-published GitHub release, a compromised mirror) is installed without notice.",
				Remediation: "Run `mise lock` so mise records the checksum, and prefer a backend that publishes checksums (aqua, core tools). If the source publishes none, list the tool in `mise.exempt_packages` once you have reviewed it.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-6",
				OldCode:     "ISSUE-1018",
				Setting:     "checksums",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool is locked without a download URL or checksum",
				Fix:         "run mise lock with --platform for each platform, and commit mise.lock",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A lock entry in `mise.lock` records nothing mise can verify a download against: a tool from a backend that downloads a per-platform binary (aqua, github, gitlab, ubi, http) is locked with no platform table, or a platform table has neither `url` nor `checksum`. mise then resolves and downloads the binary at install time with no checksum to check it against.",
				Remediation: "Run `mise lock --platform <platforms>` so mise records the URL and checksum of each platform, and commit the lockfile. List the tool in `mise.exempt_packages` if its source publishes no downloadable asset you can lock.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-7",
				OldCode:     "ISSUE-1005",
				Setting:     "provenance",
				Severity:    control.SeverityMedium,
				Title:       "mise: a tool is locked with an untrusted provenance",
				Fix:         "lock the tool from a source with a trusted provenance",
				OWASP:       control.OWASPArtifactIntegrity,
				CWE:         control.CWE494,
				Description: "A platform entry of `mise.lock` records a provenance of a kind that is not in `mise.lockfile.provenance.trusted`. mise verifies a download against the provenance its lockfile records, so a kind you do not trust is the only proof of who built the tool.",
				Remediation: "Lock the tool from a source that publishes a trusted provenance (`mise lock` records it), add the kind to `mise.lockfile.provenance.trusted` once you have reviewed it, or list the tool in `mise.exempt_packages`.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-8",
				OldCode:     "ISSUE-1006",
				Setting:     "provenance",
				Severity:    control.SeverityMedium,
				Title:       "mise: a tool is locked without a provenance",
				Fix:         "run mise lock with a recent mise, or use a source that publishes a provenance",
				OWASP:       control.OWASPArtifactIntegrity,
				CWE:         control.CWE494,
				Description: "A download locked in `mise.lock` comes from a backend listed in `mise.lockfile.provenance.required`, but its platform entry records no `provenance` (SLSA, cosign, minisign or GitHub attestations). The checksum only proves the bytes did not change after locking; provenance proves who built them.",
				Remediation: "Run `mise lock` with a mise version that records provenance, use a source that publishes it, or remove the backend from `mise.lockfile.provenance.required`.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-9",
				OldCode:     "ISSUE-1007",
				Setting:     "platforms",
				Severity:    control.SeverityLow,
				Convention:  true,
				Title:       "mise: a required platform is not locked",
				Fix:         "run mise lock with --platform for the missing platforms, and commit mise.lock",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A tool that locks per-platform downloads has no entry for a platform listed in `mise.lockfile.platforms.required`. CI or developers on that platform resolve the download at install time, outside the lockfile.",
				Remediation: "Run `mise lock --platform <platform>` for the missing platforms (or set `lockfile_platforms`) and commit the lockfile.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-LOCKFILE-10",
				OldCode:     "ISSUE-1008",
				Setting:     "format",
				Severity:    control.SeverityLow,
				Convention:  true,
				Title:       "mise: the lockfile format is older than the minimum",
				Fix:         "run mise lock --upgrade, and commit mise.lock",
				Description: "The lockfile's `lockfile_version` is older than `mise.lockfile.format.minimum_version`. Older formats record less: format 0 has no `specifiers`, so it cannot prove which request a locked version belongs to.",
				Remediation: "Run `mise lock --upgrade` to move the lockfile to the current format, and commit it.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
