package workflow

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/config/control"
)

type Uses struct {
	control.Toggle

	CollidingRefs       CollidingRefs       `json:"colliding_refs"`
	RequiredActions     RequiredActions     `json:"required_actions"`
	PinnedBySHA         PinnedBySHA         `json:"pinned_by_sha"`
	Archived            Archived            `json:"archived"`
	KnownCVEs           KnownCVEs           `json:"known_cves"`
	MissingRefs         MissingRefs         `json:"missing_refs"`
	LockfileMissingRefs LockfileMissingRefs `json:"lockfile_missing_refs"`
	AuthorizedSources   AuthorizedSources   `json:"authorized_sources"`
	MutableRemoteCode   MutableRemoteCode   `json:"mutable_remote_code"`
}

type CollidingRefs struct {
	control.Toggle
}

type RequiredActions struct {
	control.Toggle
	control.Required
}

type PinnedBySHA struct {
	control.Toggle

	TrustedOwners []string `json:"trusted_owners,omitzero"`
}

type Archived struct {
	control.Toggle
}

type KnownCVEs struct {
	control.Toggle
}

type MissingRefs struct {
	control.Toggle
}

type LockfileMissingRefs struct {
	control.Toggle
}

type AuthorizedSources struct {
	control.Toggle

	TrustGitHubOfficialActions bool `json:"trust_github_official_actions"`

	TrustSameOrgActions bool `json:"trust_same_org_actions"`

	MinimumStars int `json:"minimum_stars"`

	TrustedGitHubActions []string `json:"trusted_github_actions,omitzero"`
}

type MutableRemoteCode struct {
	control.Toggle
}

func defaultUses() Uses {
	return Uses{
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		RequiredActions: RequiredActions{
			Required: control.Required{RequiredGroups: [][]string{}},
		},
		PinnedBySHA: PinnedBySHA{
			Enabled:       true,
			TrustedOwners: []string{"actions", "github", "dependabot"},
		},
		Archived: Archived{
			Enabled: true,
		},
		KnownCVEs: KnownCVEs{
			Enabled: true,
		},
		MissingRefs: MissingRefs{
			Enabled: true,
		},
		LockfileMissingRefs: LockfileMissingRefs{
			Enabled: true,
		},
		AuthorizedSources: AuthorizedSources{
			Enabled:                    true,
			TrustGitHubOfficialActions: true,
			TrustSameOrgActions:        true,
			MinimumStars:               20000,
			TrustedGitHubActions: []string{
				"aws-actions/*",
				"google-github-actions/*",
				"googleapis/*",
				"Azure/*",
				"cloudflare/*",
				"hashicorp/*",
				"pulumi/*",
				"digitalocean/*",
				"ibm/*",
				"oracle-actions/*",
				"canonical/*",
				"fastly/*",
				"docker/*",
				"gradle/*",
				"goreleaser/*",
				"bazel-contrib/*",
				"jfrog/*",
				"jfrog-fastci/*",
				"dagger/*",
				"buildkite/*",
				"CircleCI-Public/*",
				"earthly/*",
				"pypa/*",
				"ruby/*",
				"denoland/*",
				"oven-sh/*",
				"astral-sh/*",
				"golangci/*",
				"dart-lang/*",
				"erlef/*",
				"haskell-actions/*",
				"julia-actions/*",
				"ocaml/*",
				"conda-incubator/*",
				"r-lib/*",
				"sbt/*",
				"VirtusLab/*",
				"gleam-lang/*",
				"getplumber/*",
				"step-security/*",
				"ossf/*",
				"sigstore/*",
				"slsa-framework/*",
				"aquasecurity/*",
				"anchore/*",
				"snyk/*",
				"SonarSource/*",
				"trufflesecurity/*",
				"gitleaks/*",
				"chainguard-dev/*",
				"GitGuardian/*",
				"bridgecrewio/*",
				"zaproxy/*",
				"Checkmarx/*",
				"veracode/*",
				"tenable/*",
				"semgrep/*",
				"in-toto/*",
				"sonatype/*",
				"sonatype-nexus-community/*",
				"checkmarx-ts/*",
				"Qualys/*",
				"orcasecurity/*",
				"oxsecurity/*",
				"codecov/*",
				"getsentry/*",
				"DataDog/*",
				"cypress-io/*",
				"CodSpeedHQ/*",
				"codspeedhq/*",
				"JetBrains/*",
				"microsoft/*",
				"atlassian/*",
				"Shopify/*",
				"netlify/*",
				"planetscale/*",
				"supabase/*",
				"expo/*",
				"grafana/*",
				"honeycombio/*",
				"newrelic/*",
				"saucelabs/*",
				"mongodb/*",
				"adobe/*",
				"facebook/*",
				"helm/*",
				"kubernetes-sigs/*",
				"opentofu/*",
				"ansible/*",
				"ansible-community/*",
				"pnpm/*",
				"anthropics/*",
				"openai/*",
				"slackapi/*",
				"google/*",
				"golang/*",
				"dependabot/*",
				"rubygems/*",
				"apple-actions/*",
				"redhat-actions/*",
				"graalvm/*",
				"arduino/*",
				"msys2/*",
				"android-actions/*",
				"changesets/*",
				"tauri-apps/*",
				"biomejs/*",
				"bufbuild/*",
				"reviewdog/*",
				"hadolint/*",
				"gittools/*",
				"fsfe/*",
				"cachix/*",
				"nix-community/*",
				"DeterminateSystems/*",
				"1Password/*",
				"tailscale/*",
				"octokit/*",
				"NuGet/*",
				"depot/*",
				"chromaui/*",
				"signpath/*",
				"rust-lang/*",
				"apache/*",
				"Homebrew/*",
				"PyO3/*",
				"EmbarkStudios/*",
				"bytecodealliance/*",
				"emscripten-core/*",
				"devcontainers/*",
				"renovatebot/*",
				"prefix-dev/*",
				"scientific-python/*",
				"browserstack/*",
				"digicert/*",
				"zizmorcore/*",
				"go-task/*",
				"namespacelabs/*",
				"voidzero-dev/*",
				"crowdin/*",
				"linear/*",
				"qltysh/*",
				"flatpak/*",
				"peter-evans/*",
			},
		},
		MutableRemoteCode: MutableRemoteCode{
			Enabled: true,
		},
	}
}

func uses() control.Control {
	return control.Control{
		Name:        "workflow.uses",
		Description: "The actions and reusable workflows the workflows use: where they come from, their versions, and the ones that must be there.",
		Issues: slices.Concat(
			control.CollidingRefsIssues("GH-WORKFLOW-USES-1"),
			[]control.Issue{
				{
					Code:        "GH-WORKFLOW-USES-2",
					OldCode:     "ISSUE-417",
					Setting:     "required_actions",
					Severity:    control.SeverityHigh,
					Convention:  true,
					Title:       "Required action or reusable workflow is missing",
					Fix:         "add the required action or reusable workflow",
					Description: "A GitHub action or reusable workflow declared as required in `github.workflow.uses.required_actions.required_groups` is not referenced by any job or step in the project's `.github/workflows/` files. The missing reference means a mandatory security scan, compliance check, or organization-wide workflow is not actually running on this repository.",
					Remediation: "Add a `uses: <owner>/<repo>[@<ref>]` step that references the required action, or a `jobs.<name>.uses: <owner>/<repo>/.github/workflows/<file>.yml@<ref>` job that calls the required reusable workflow. The exact path declared in `.plumber.yaml` under `github.workflow.uses.required_actions` is matched ref-agnostically, so any pinned ref works.",
					Role:        control.RoleGate,
				},
				{
					Code:              "GH-WORKFLOW-USES-3",
					OldCode:           "ISSUE-701",
					Setting:           "pinned_by_sha",
					Severity:          control.SeverityHigh,
					Title:             "Third-party action reference is not pinned by commit SHA",
					Fix:               "replace the version with its full commit SHA, and keep the version in a comment",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE494,
					Description:       "A GitHub Actions workflow references a third-party action with a mutable ref (tag or branch) instead of a 40-character commit SHA. Tag and branch refs can be reassigned by the action's maintainer, or by an attacker who compromises the action's repository, to point at arbitrary code, which then runs inside the caller workflow with its secrets. The March 2025 tj-actions/changed-files compromise (CVE-2025-30066) propagated this way to hundreds of repositories, including aquasecurity/trivy. A tag backed by an immutable GitHub release (`immutable: true` on the release of that exact tag) can never be moved or deleted, so it is accepted as pinned and listed with `pinnedVia: immutable_release`; a floating major tag such as `@v4` has no release behind it and is still reported. The exemption needs a GitHub token: when the release cannot be read, the reference is reported. When the analyzed branch commits a workflow dependency lockfile (`.github/workflows/actions.lock`), the runner executes the commits it records for the steps of the workflows it lists under `workflows:`, so a step whose workflow lists its reference, with a dependency entry, is accepted and listed with `pinnedVia: workflow_lockfile`. GitHub applies the lockfile per workflow file: a workflow it does not list runs its actions at their live refs, and its steps are reported with a message that says so. Reusable workflows are not in the lockfile schema: a reusable-workflow call is still reported when its ref is mutable, and so are the steps of a reusable workflow defined in another repository (that repository's own lockfile is not read). A caller's run fails to start when a called reusable workflow has no lockfile of its own, but that requirement does not pin the call. A lockfile Plumber cannot read (not YAML, an unknown `version`) locks no step, with a warning.",
					Remediation:       "Replace `uses: owner/action@v4` with `uses: owner/action@<40-char-sha>` and add a `# vX.Y.Z` comment to document the version, or reference the exact tag of an immutable release (`uses: owner/action@v4.2.1`) when the action publishes immutable releases. Tools like Dependabot's `version-update-strategy: sha-and-version` can automate the update flow. For step references, a workflow lockfile is an alternative (`gh extension install github/gh-actions-lock && gh actions-lock`); lockfiles are not available on GitHub Enterprise Server, and workflows using local-path actions cannot be onboarded yet. Reusable workflow calls still need a commit SHA, lockfile or not. Official GitHub-owned actions (actions/*, github/*) can be excluded if they are in the workflow's trusted boundary.",
					NestedRemediation: "Pin the outermost action to a commit SHA whose definition pins this reference, or vendor the chain into `./.github/actions/` and pin it there. The reference sits in a container you do not edit (the finding names it), so asking its maintainer to pin it is the lasting fix.",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:              "GH-WORKFLOW-USES-4",
					OldCode:           "ISSUE-702",
					Setting:           "archived",
					Severity:          control.SeverityHigh,
					Title:             "Action is hosted in an archived repository",
					Fix:               "replace it with an action that is maintained",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE1104,
					Description:       "A GitHub Actions workflow references an action whose upstream repository is archived. Archived repos no longer receive maintenance (security fixes, dependency bumps, compatibility patches all stop), and any existing vulnerability stays open forever. A new SHA can still be pushed by the last maintainer, so even pinning by SHA does not make the reference safe against a future takeover.",
					Remediation:       "Replace the action with a maintained fork (audit the fork's owner first) or with an equivalent step implemented inline. If the behaviour is trivial, inlining the shell logic avoids the supply-chain dependency entirely.",
					NestedRemediation: "Replace the outermost action, or vendor the chain into `./.github/actions/` and drop the archived action there. The archived repository is pulled in by a container you do not edit (the finding names it), so ask its maintainer to move off it.",
					Role:              control.RoleHygiene,
				},
				{
					Code:              "GH-WORKFLOW-USES-5",
					OldCode:           "ISSUE-703",
					Setting:           "known_cves",
					Severity:          control.SeverityCritical,
					Title:             "Action version carries a published security advisory",
					Fix:               "upgrade to a version that the advisory doesn't list",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE1395,
					Description:       "The pinned version of this action appears in the GitHub Advisory Database under the `actions` ecosystem. Running a workflow on a known-vulnerable action version inherits the published vulnerability class (RCE, secret exfiltration, privilege escalation, depending on the advisory). Examples from history: tj-actions/changed-files (CVE-2025-30066), reviewdog/action-setup with the March 2025 compromise, unpatched releases of `actions/artifact`. This check reports every advisory whose affected-version range covers the pinned ref.",
					Remediation:       "Upgrade the action to a version outside the advisory's affected range (the advisory page lists a fixed-in version). Pin by SHA once upgraded so future retags cannot silently revert the fix. Configure Dependabot with `package-ecosystem: github-actions` to receive PR alerts when new advisories land.",
					NestedRemediation: "Move the outermost action to a release whose chain pulls a patched version, or vendor the chain into `./.github/actions/` and upgrade the vulnerable action there. The vulnerable reference sits in a container you do not edit (the finding names it), so ask its maintainer to upgrade it.",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:              "GH-WORKFLOW-USES-6",
					OldCode:           "ISSUE-707",
					Setting:           "missing_refs",
					Severity:          control.SeverityCritical,
					Title:             "Pinned commit SHA does not belong to the action's repository",
					Fix:               "use a commit SHA of the action's own repository",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE829,
					Description:       "A workflow pins an action to a commit SHA that does not resolve in the action's upstream repository. That means either the SHA was mistyped (the reference silently runs whatever tag/branch GitHub falls back to, typically the default branch) or, far worse, the author was tricked by a PR comment / stargazer dashboard showing a detached commit that was never merged upstream. The name-and-SHA combination is the precise form of the `impostor commit` attack documented in academic supply-chain literature.",
					Remediation:       "Replace the reference with a SHA that actually belongs to the action's repository. Use `gh api repos/<owner>/<repo>/commits/<sha>` to verify before committing the change. That endpoint only accepts commit SHAs, so a pin naming an annotated tag object answers 422 there; check it with `gh api repos/<owner>/<repo>/git/tags/<sha>` instead, which also reports the tag name and the commit it points at.",
					NestedRemediation: "Pin the outermost action to a version whose chain only pins commits that exist upstream, or vendor the chain into `./.github/actions/` with a pin that exists. The bad pin sits in a container you do not edit (the finding names it), so report it to its maintainer.",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:              "GH-WORKFLOW-USES-7",
					OldCode:           "ISSUE-713",
					Setting:           "authorized_sources",
					Severity:          control.SeverityHigh,
					Convention:        true,
					Title:             "Action comes from an unauthorized source",
					Fix:               "use an action from an authorized source, or authorize this one",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE829,
					Description:       "A GitHub Actions workflow references an action whose source is not authorized. Every third-party action runs with the caller workflow's token and secrets, so an unvetted owner is a direct supply-chain entry point: the vector behind the tj-actions/changed-files compromise (CVE-2025-30066), where an attacker also exploited repository rename/re-creation to squat a once-trusted name. Restricting actions to GitHub-official owners, an explicit org allowlist, and a minimum-popularity floor shrinks that attack surface to vetted sources.",
					Remediation:       "Use an action from an authorized source. Configure the allowlist in .plumber.yaml under github.workflow.uses.authorized_sources: keep trust_github_official_actions on for actions/* and github/*, add trusted owners or actions to trusted_github_actions (exact `owner/repo` or `owner/*`), and optionally set minimum_stars to require a popularity threshold. Vendoring the action into a local `./.github/actions/…` directory removes the external dependency entirely.",
					NestedRemediation: "Replace the outermost action with one whose chain only pulls authorized sources, or vendor the chain into `./.github/actions/` and replace the reference there. The reference sits in a container you do not edit (the finding names it), so ask its maintainer to depend on authorized sources.",
					Role:              control.RoleHygiene,
				},
				{
					Code:              "GH-WORKFLOW-USES-8",
					OldCode:           "ISSUE-714",
					Setting:           "mutable_remote_code",
					Severity:          control.SeverityHigh,
					Title:             "Action fetches and runs remote code from a mutable ref (in the open)",
					Fix:               "use an action that checks what it downloads",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE494,
					Description:       "A third-party action's own source fetches and executes a script from a MOVING ref (a branch such as main/master, not a tag or SHA) of another repository at runtime, and does not verify the download against a checksum. Pinning the action by commit SHA does not reach this: the fetched code can change with nothing committed where the pin can see it, so a compromise or retag of that upstream branch runs arbitrary code in the job with its token and secrets. The canonical example is anchore/scan-action, which fetches `raw.githubusercontent.com/anchore/grype/main/install.sh` and runs it. This is a static, text-level match on the action's source: it catches the in-the-open shape, not an author who deliberately hides the fetch (see GH-WORKFLOW-USES-9), so a clean result asserts 'no known pattern seen', not 'safe'.",
					Remediation:       "Prefer an action that pins its downloads to an immutable ref AND verifies a checksum. Otherwise install the tool yourself from a pinned release, verify it against a checksum committed to your repo, and run it directly; or vendor the action and pin its internal fetch. A fetch that already verifies a pinned checksum is content-pinned and is not flagged here.",
					NestedRemediation: "Replace the outermost action, or vendor the chain into `./.github/actions/` and replace the step that fetches mutable code. A SHA pin on the outermost action does not reach this code and the container that runs it is one you do not edit (the finding names it), so ask its maintainer to pin and verify the download.",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:              "GH-WORKFLOW-USES-9",
					OldCode:           "ISSUE-715",
					Setting:           "mutable_remote_code",
					Severity:          control.SeverityCritical,
					Title:             "Action obfuscates a remote code fetch/exec",
					Fix:               "stop using this action until its hidden code is explained",
					OWASP:             control.OWASPDependencyChain,
					CWE:               control.CWE506,
					Description:       "The action's own source decodes and then executes code: `base64 -d | sh`, `eval \"$(… | base64 -d)\"`, `eval(atob(…))`, `new Function(atob(x))`, a hex/xxd decode piped to a shell, and similar. No legitimate action needs to hide what it runs at runtime, so obfuscation-then-execute is treated as the strongest signal regardless of the host, ref, or encoding used. This deliberately does NOT chase every possible encoding (an unbounded space); it flags the act of hiding itself, which is what makes a clean result meaningful here.",
					Remediation:       "Remove the obfuscation. If the action is a dependency, drop or vendor it and replace the hidden fetch with an explicit, pinned, checksum-verified install. An action that must decode data at runtime should not feed that decoded value into a shell or eval.",
					NestedRemediation: "Stop using the outermost action until the obfuscated fetch in its chain is explained, or vendor the chain into `./.github/actions/` without that step. The container that hides it is one you do not edit (the finding names it), so report it to its maintainer.",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:              "GH-WORKFLOW-USES-10",
					OldCode:           "ISSUE-716",
					Setting:           "mutable_remote_code",
					Severity:          control.SeverityLow,
					Convention:        true,
					Title:             "Action source could not be verified",
					Fix:               "run again with a token that can read the action",
					Description:       "Plumber could not fetch the action's own source (a network error, API rate limit, GitHub Enterprise Server host, private repo, or a Docker-image action) so it could not confirm whether the action fetches mutable remote code at runtime. This is surfaced as an explicit could-not-verify finding rather than a silent pass, because a silent pass would let the same repository score differently across CI environments and would over-claim safety on an unchecked dependency.",
					Remediation:       "Re-run where the action source is reachable (authenticated token, network access) to get a definitive result, or vendor the action so its source is local and auditable. This finding is informational: it flags an unchecked dependency, not a confirmed problem.",
					NestedRemediation: "Give the run read access to the container's source (a token that can read it), or vendor the chain into `./.github/actions/` so it can be scanned. The container is one you do not edit (the finding names it).",
					Role:              control.RoleEntry,
					EntryKind:         control.EntryMutableDependency,
				},
				{
					Code:        "GH-WORKFLOW-USES-11",
					OldCode:     "ISSUE-718",
					Setting:     "lockfile_missing_refs",
					Severity:    control.SeverityMedium,
					Title:       "Workflow lockfile misses a reference",
					Fix:         "run gh actions-lock, and commit the lockfile",
					OWASP:       control.OWASPDependencyChain,
					Description: "The workflow lockfile (`.github/workflows/actions.lock`) lists the workflow under `workflows:`, and the runner then requires every remote action the workflow uses to be listed in that entry. A `uses:` written in the workflow that the entry does not list stops the whole run at startup (`Invalid lockfile: The lockfile is missing ...`), whether or not `dependencies:` has an entry for it. A remote action inside a `./` or `$/` composite action of the repository is checked when the step runs: one the entry does not list fails that step (`lockfile missing pin for ...`) after the earlier steps ran. `gh actions-lock` cannot list what a `./` composite uses, so a `./` composite fails in a listed workflow unless every remote action it calls is also one the workflow uses directly. An entry written `[]` gives the job no lockfile at runtime, so only the workflow's own steps are checked there. The reference never runs unlocked: the run or the step fails, and the usual way out, dropping the workflow from the lockfile, runs every action of it at its live ref.",
					Remediation: "Run `gh actions-lock` to add the reference to the workflow's entry. For a `./` composite the workflow calls, run `gh actions-lock --migrate-local-actions`, which rewrites `uses: ./…` to the self-repository form `uses: $/…` that the lockfile can cover, then locks what it uses. The flag does not touch a composite's `action.yml`: change a `./` written there to `$/` by hand.",
					Role:        control.RoleHygiene,
				},
			},
		),
	}
}
