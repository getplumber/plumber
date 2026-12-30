package workflow

import (
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type Uses struct {
	setting.Toggle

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
	setting.Toggle
}

type RequiredActions struct {
	setting.Toggle
	setting.Required
}

type PinnedBySHA struct {
	setting.Toggle

	TrustedOwners []string `json:"trusted_owners,omitzero"`
}

type Archived struct {
	setting.Toggle
}

type KnownCVEs struct {
	setting.Toggle
}

type MissingRefs struct {
	setting.Toggle
}

type LockfileMissingRefs struct {
	setting.Toggle
}

type AuthorizedSources struct {
	setting.Toggle

	TrustGitHubOfficialActions bool `json:"trust_github_official_actions"`

	TrustSameOrgActions bool `json:"trust_same_org_actions"`

	MinimumStars int `json:"minimum_stars"`

	TrustedGitHubActions []string `json:"trusted_github_actions,omitzero"`
}

type MutableRemoteCode struct {
	setting.Toggle
}

func defaultUses() Uses {
	return Uses{
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		RequiredActions: RequiredActions{
			Required: setting.Required{RequiredGroups: [][]string{}},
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
