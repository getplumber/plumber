package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Actions struct {
	MustBePinnedByCommitSHA         *MustBePinnedByCommitSHA         `json:"must_be_pinned_by_commit_sha,omitzero"`
	MustComeFromAuthorizedSources   *MustComeFromAuthorizedSources   `json:"must_come_from_authorized_sources,omitzero"`
	MustNotBeArchived               *MustNotBeArchived               `json:"must_not_be_archived,omitzero"`
	RefsMustExistUpstream           *RefsMustExistUpstream           `json:"refs_must_exist_upstream,omitzero"`
	MustNotCarryKnownCVEs           *MustNotCarryKnownCVEs           `json:"must_not_carry_known_cves,omitzero"`
	MustNotExecuteMutableRemoteCode *MustNotExecuteMutableRemoteCode `json:"must_not_execute_mutable_remote_code,omitzero"`
}

type MustBePinnedByCommitSHA struct {
	control.Toggle

	TrustedOwners []string `json:"trusted_owners,omitzero"`
}

type MustComeFromAuthorizedSources struct {
	control.Toggle

	TrustGitHubOfficialActions bool `json:"trust_github_official_actions"`

	TrustSameOrgActions bool `json:"trust_same_org_actions"`

	MinimumStars int `json:"minimum_stars"`

	TrustedGitHubActions []string `json:"trusted_github_actions,omitzero"`

	IncludePlumberDefaults bool `json:"include_plumber_defaults"`
}

type MustNotBeArchived struct {
	control.Toggle
}

type RefsMustExistUpstream struct {
	control.Toggle
}

type MustNotCarryKnownCVEs struct {
	control.Toggle
}

type MustNotExecuteMutableRemoteCode struct {
	control.Toggle
}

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
