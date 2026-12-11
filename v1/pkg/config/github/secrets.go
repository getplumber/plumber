package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Secrets struct {
	control.Toggle

	PersistedCredentials PersistedCredentials `json:"persisted_credentials"`
	InheritedSecrets     InheritedSecrets     `json:"inherited_secrets"`
	ExportedContext      ExportedContext      `json:"exported_context"`
}

type PersistedCredentials struct {
	control.Toggle
}

type InheritedSecrets struct {
	control.Toggle
}

type ExportedContext struct {
	control.Toggle
}

func defaultSecrets() Secrets {
	return Secrets{
		Enabled: true,
		PersistedCredentials: PersistedCredentials{
			Enabled: true,
		},
		InheritedSecrets: InheritedSecrets{
			Enabled: true,
		},
		ExportedContext: ExportedContext{
			Enabled: true,
		},
	}
}

func secrets() control.Control {
	return control.Control{
		Name:        "secrets",
		Description: "How the workflows handle secrets and credentials.",
		Checks: []control.Check{
			{
				ID:          "CTRL-307",
				Name:        "persisted_credentials",
				Title:       "Checkout must not persist credentials",
				Description: "Detects checkout steps that persist credentials in .git/config, especially when a later step uploads that path into an artifact.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-307",
						Severity:    control.SeverityLow,
						Title:       "Checkout persists credentials in .git/config (latent)",
						Description: "A GitHub Actions job runs `actions/checkout` without disabling credential persistence. By default the action writes GITHUB_TOKEN into the cloned repository's .git/config, where it survives for the lifetime of the job. On its own this is latent hygiene: the token is discarded when the job ends. It becomes a demonstrable leak only when a later step packs `.git` into an uploaded artifact (escalated to ISSUE-310) or when fork-controlled code runs in the job (covered by ISSUE-802 / ISSUE-804).",
						Remediation: "Add `with: { persist-credentials: false }` on every `uses: actions/checkout@*` step unless the job legitimately needs to push back. When push is required, scope the token with an explicit `permissions:` block.",
						Role:        control.RolePrivilege,
					},
					{
						Code:        "ISSUE-310",
						Severity:    control.SeverityHigh,
						Title:       "Persisted checkout credentials packed into an uploaded artifact",
						Description: "A GitHub Actions job runs `actions/checkout` with credential persistence enabled and then a later `actions/upload-artifact` step uploads a `.git`-inclusive path (the workspace root, `.`, or a path naming `.git`). The GITHUB_TOKEN written into `.git/config` is packed into the artifact, which is downloadable (anonymously, on public repos), so the token is exfiltrable. This is the canonical, demonstrable ArtiPACKED leak.",
						Remediation: "Add `with: { persist-credentials: false }` on the `actions/checkout@*` step, or upload a scoped path that excludes `.git` (e.g. `path: dist/` instead of `path: .`). When push is required, scope the token with an explicit `permissions:` block.",
						Role:        control.RolePrivilege,
					},
				},
			},
			{
				ID:          "CTRL-302",
				Name:        "inherited_secrets",
				Title:       "Reusable workflows must not inherit secrets",
				Description: "Detects reusable workflow calls made with secrets: inherit, which forwards every secret visible to the caller regardless of what the reusable workflow needs.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-302",
						Severity:    control.SeverityHigh,
						Title:       "Reusable workflow called with `secrets: inherit`",
						Description: "A GitHub Actions job calls a reusable workflow (`jobs.<name>.uses: owner/repo/.github/workflows/x.yml@ref`) with `secrets: inherit`. The call forwards every secret visible to the caller (repo, organisation, environment) to the reusable workflow, regardless of what the reusable workflow actually needs. A compromise of the reusable workflow (upstream maintainer account, malicious PR merged on the reusable side, tag retag) then sees the full secret surface of every caller.",
						Remediation: "Replace `secrets: inherit` with an explicit mapping that names only the secrets the reusable workflow needs: `secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`. For internal reusable workflows hosted in the same repository the risk is lower but the principle stands: narrow the scope so a future incident exposes a minimum.",
						Role:        control.RolePrivilege,
					},
				},
			},
			{
				ID:          "CTRL-309",
				Name:        "exported_context",
				Title:       "Workflows must not expose all secrets at once",
				Description: "Flags workflow steps that serialize the entire secrets context with toJson, exposing every secret the job can access.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-309",
						Severity:    control.SeverityCritical,
						Title:       "Entire secrets context exported via toJson(secrets)",
						Description: "A GitHub Actions workflow serialises the whole `secrets` context with `toJson(secrets)` or `toJSON(secrets)` and pipes the result into a step's environment, run script, or `with:` input. The resulting string contains every secret the job has access to (repository, organisation and environment) and travels through whatever downstream consumer the step passes it to (a third-party action, a remote server, a log line). Even with GitHub's automatic log redaction, a single `echo` of the JSON payload has been enough to leak tokens in past supply-chain incidents; a compromised reusable action sees them directly regardless of logging.",
						Remediation: "Pass only the specific secrets the step needs, by name: `env: { TOKEN: ${{ secrets.NPM_TOKEN }} }`. If the step forwards credentials to a reusable workflow, name each one in the `secrets:` block of the call rather than using `toJson(secrets)`.",
						Role:        control.RolePrivilege,
					},
				},
			},
		},
	}
}
