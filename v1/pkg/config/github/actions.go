package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Actions holds the actions controls.
type Actions struct {
	MustBePinnedByCommitSHA         *MustBePinnedByCommitSHA         `json:"must_be_pinned_by_commit_sha,omitzero"`
	MustComeFromAuthorizedSources   *MustComeFromAuthorizedSources   `json:"must_come_from_authorized_sources,omitzero"`
	MustNotBeArchived               *MustNotBeArchived               `json:"must_not_be_archived,omitzero"`
	RefsMustExistUpstream           *RefsMustExistUpstream           `json:"refs_must_exist_upstream,omitzero"`
	MustNotCarryKnownCVEs           *MustNotCarryKnownCVEs           `json:"must_not_carry_known_cves,omitzero"`
	MustNotExecuteMutableRemoteCode *MustNotExecuteMutableRemoteCode `json:"must_not_execute_mutable_remote_code,omitzero"`
}

// MustBePinnedByCommitSHA is the configuration of the control
// actions.must_be_pinned_by_commit_sha. Requires third-party GitHub Actions to
// be pinned to a full commit SHA instead of a mutable tag or branch reference.
type MustBePinnedByCommitSHA struct {
	control.Toggle

	// List of action-owner prefixes exempt from the pin-by-SHA requirement,
	// the owner and repository matched case-insensitively; only owners already
	// inside the workflow's trust boundary should be listed.
	TrustedOwners []string `json:"trusted_owners,omitzero"`
}

// MustComeFromAuthorizedSources is the configuration of the control
// actions.must_come_from_authorized_sources. Verifies that third-party GitHub
// Actions referenced in workflows come from an authorized owner, org
// allowlist, or minimum-popularity source.
type MustComeFromAuthorizedSources struct {
	control.Toggle

	// Trusts first-party GitHub-owned actions (actions/*, github/*).
	TrustGitHubOfficialActions bool `json:"trust_github_official_actions"`

	// Trusts actions whose owner is the same org or user as the scanned
	// repository.
	TrustSameOrgActions bool `json:"trust_same_org_actions"`

	// When greater than 0, trusts any action whose upstream repository has at
	// least this many GitHub stars; 0 disables the star check.
	MinimumStars int `json:"minimum_stars"`

	// Lists action sources that are always allowed; each entry is an exact
	// owner/repo or an owner/* wildcard, matched case-insensitively.
	TrustedGitHubActions []string `json:"trusted_github_actions,omitzero"`

	// In overlay mode, unions Plumber's curated default trusted list with
	// trusted_github_actions; set false to trust only the listed entries;
	// ignored in legacy mode.
	IncludePlumberDefaults bool `json:"include_plumber_defaults"`
}

// MustNotBeArchived is the configuration of the control
// actions.must_not_be_archived. Flags actions hosted in a GitHub repository
// that has been archived, since it no longer receives maintenance or security
// fixes.
type MustNotBeArchived struct {
	control.Toggle
}

// RefsMustExistUpstream is the configuration of the control
// actions.refs_must_exist_upstream. Verifies that a pinned action commit SHA
// actually exists in the action's upstream repository.
type RefsMustExistUpstream struct {
	control.Toggle
}

// MustNotCarryKnownCVEs is the configuration of the control
// actions.must_not_carry_known_cves. Verifies that the pinned version of every
// third-party action is free of published security advisories in the GitHub
// Advisory Database.
type MustNotCarryKnownCVEs struct {
	control.Toggle
}

// MustNotExecuteMutableRemoteCode is the configuration of the control
// actions.must_not_execute_mutable_remote_code. Detects third-party actions
// whose own source fetches and executes code from a mutable ref without
// verifying it against a checksum, including obfuscated fetch-then-execute
// patterns.
type MustNotExecuteMutableRemoteCode struct {
	control.Toggle
}

// defaultActions returns the actions controls of the built-in default.
func defaultActions() Actions {
	return Actions{
		MustBePinnedByCommitSHA: &MustBePinnedByCommitSHA{
			Toggle:        control.Toggle{Enabled: true},
			TrustedOwners: []string{"actions", "github", "dependabot"},
		},
		MustComeFromAuthorizedSources: &MustComeFromAuthorizedSources{
			Toggle:                     control.Toggle{Enabled: true},
			TrustGitHubOfficialActions: true,
			TrustSameOrgActions:        true,
			IncludePlumberDefaults:     true,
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
		MustNotBeArchived: &MustNotBeArchived{
			Toggle: control.Toggle{Enabled: true},
		},
		RefsMustExistUpstream: &RefsMustExistUpstream{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotCarryKnownCVEs: &MustNotCarryKnownCVEs{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotExecuteMutableRemoteCode: &MustNotExecuteMutableRemoteCode{
			Toggle: control.Toggle{Enabled: true},
		},
	}
}
