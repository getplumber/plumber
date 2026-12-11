package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Actions struct {
	control.Toggle

	PinnedBySHA       PinnedBySHA       `json:"pinned_by_sha"`
	AuthorizedSources AuthorizedSources `json:"authorized_sources"`
	Archived          Archived          `json:"archived"`
	MissingRefs       MissingRefs       `json:"missing_refs"`
	KnownCVEs         KnownCVEs         `json:"known_cves"`
	MutableRemoteCode MutableRemoteCode `json:"mutable_remote_code"`
}

type PinnedBySHA struct {
	control.Toggle

	TrustedOwners []string `json:"trusted_owners,omitzero"`
}

type AuthorizedSources struct {
	control.Toggle

	TrustGitHubOfficialActions bool `json:"trust_github_official_actions"`

	TrustSameOrgActions bool `json:"trust_same_org_actions"`

	MinimumStars int `json:"minimum_stars"`

	TrustedGitHubActions []string `json:"trusted_github_actions,omitzero"`

	IncludePlumberDefaults bool `json:"include_plumber_defaults"`
}

type Archived struct {
	control.Toggle
}

type MissingRefs struct {
	control.Toggle
}

type KnownCVEs struct {
	control.Toggle
}

type MutableRemoteCode struct {
	control.Toggle
}

func defaultActions() Actions {
	return Actions{
		Enabled: true,
		PinnedBySHA: PinnedBySHA{
			Enabled:       true,
			TrustedOwners: []string{"actions", "github", "dependabot"},
		},
		AuthorizedSources: AuthorizedSources{
			Enabled:                    true,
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
		Archived: Archived{
			Enabled: true,
		},
		MissingRefs: MissingRefs{
			Enabled: true,
		},
		KnownCVEs: KnownCVEs{
			Enabled: true,
		},
		MutableRemoteCode: MutableRemoteCode{
			Enabled: true,
		},
	}
}
