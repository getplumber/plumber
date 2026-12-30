package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Secrets struct {
	control.Toggle

	InheritedSecrets     InheritedSecrets     `json:"inherited_secrets"`
	PersistedCredentials PersistedCredentials `json:"persisted_credentials"`
	ExportedContext      ExportedContext      `json:"exported_context"`
}

type InheritedSecrets struct {
	control.Toggle
}

type PersistedCredentials struct {
	control.Toggle
}

type ExportedContext struct {
	control.Toggle
}

func defaultSecrets() Secrets {
	return Secrets{
		Enabled: true,
		InheritedSecrets: InheritedSecrets{
			Enabled: true,
		},
		PersistedCredentials: PersistedCredentials{
			Enabled: true,
		},
		ExportedContext: ExportedContext{
			Enabled: true,
		},
	}
}

func secrets() control.Control {
	return control.Control{
		Name:        "workflow.secrets",
		Description: "How the workflows handle secrets and credentials.",
		Issues: []control.Issue{
			{
				Code:        "GH-WORKFLOW-SECRETS-1",
				OldCode:     "ISSUE-302",
				Setting:     "inherited_secrets",
				Severity:    control.SeverityHigh,
				Title:       "Reusable workflow called with `secrets: inherit`",
				Fix:         "replace secrets: inherit with the secrets that the workflow needs",
				OWASP:       control.OWASPPipelineAccess,
				CWE:         control.CWE250,
				Description: "A GitHub Actions job calls a reusable workflow (`jobs.<name>.uses: owner/repo/.github/workflows/x.yml@ref`) with `secrets: inherit`. The call forwards every secret visible to the caller (repo, organisation, environment) to the reusable workflow, regardless of what the reusable workflow actually needs. A compromise of the reusable workflow (upstream maintainer account, malicious PR merged on the reusable side, tag retag) then sees the full secret surface of every caller.",
				Remediation: "Replace `secrets: inherit` with an explicit mapping that names only the secrets the reusable workflow needs: `secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`. For internal reusable workflows hosted in the same repository the risk is lower but the principle stands: narrow the scope so a future incident exposes a minimum.",
				Role:        control.RolePrivilege,
			},
			{
				Code:        "GH-WORKFLOW-SECRETS-2",
				OldCode:     "ISSUE-307",
				Setting:     "persisted_credentials",
				Severity:    control.SeverityLow,
				Title:       "Checkout persists credentials in .git/config (latent)",
				Fix:         "add persist-credentials: false to the checkout",
				OWASP:       control.OWASPHygiene,
				CWE:         control.CWE522,
				Description: "A GitHub Actions job runs `actions/checkout` without disabling credential persistence. By default the action writes GITHUB_TOKEN into the cloned repository's .git/config, where it survives for the lifetime of the job. On its own this is latent hygiene: the token is discarded when the job ends. It becomes a demonstrable leak only when a later step packs `.git` into an uploaded artifact (escalated to GH-WORKFLOW-SECRETS-4) or when fork-controlled code runs in the job (covered by GH-WORKFLOW-TRIGGERS-2 / GH-WORKFLOW-TRIGGERS-3).",
				Remediation: "Add `with: { persist-credentials: false }` on every `uses: actions/checkout@*` step unless the job legitimately needs to push back. When push is required, scope the token with an explicit `permissions:` block.",
				Role:        control.RolePrivilege,
			},
			{
				Code:        "GH-WORKFLOW-SECRETS-3",
				OldCode:     "ISSUE-309",
				Setting:     "exported_context",
				Severity:    control.SeverityCritical,
				Title:       "Entire secrets context exported via toJson(secrets)",
				Fix:         "pass only the secrets that the step needs, by name",
				OWASP:       control.OWASPHygiene,
				CWE:         control.CWE201,
				Description: "A GitHub Actions workflow serialises the whole `secrets` context with `toJson(secrets)` or `toJSON(secrets)` and pipes the result into a step's environment, run script, or `with:` input. The resulting string contains every secret the job has access to (repository, organisation and environment) and travels through whatever downstream consumer the step passes it to (a third-party action, a remote server, a log line). Even with GitHub's automatic log redaction, a single `echo` of the JSON payload has been enough to leak tokens in past supply-chain incidents; a compromised reusable action sees them directly regardless of logging.",
				Remediation: "Pass only the specific secrets the step needs, by name: `env: { TOKEN: ${{ secrets.NPM_TOKEN }} }`. If the step forwards credentials to a reusable workflow, name each one in the `secrets:` block of the call rather than using `toJson(secrets)`.",
				Role:        control.RolePrivilege,
			},
			{
				Code:        "GH-WORKFLOW-SECRETS-4",
				OldCode:     "ISSUE-310",
				Setting:     "persisted_credentials",
				Severity:    control.SeverityHigh,
				Title:       "Persisted checkout credentials packed into an uploaded artifact",
				Fix:         "add persist-credentials: false to the checkout, or leave .git out of the artifact",
				OWASP:       control.OWASPHygiene,
				CWE:         control.CWE212,
				Description: "A GitHub Actions job runs `actions/checkout` with credential persistence enabled and then a later `actions/upload-artifact` step uploads a `.git`-inclusive path (the workspace root, `.`, or a path naming `.git`). The GITHUB_TOKEN written into `.git/config` is packed into the artifact, which is downloadable (anonymously, on public repos), so the token is exfiltrable. This is the canonical, demonstrable ArtiPACKED leak.",
				Remediation: "Add `with: { persist-credentials: false }` on the `actions/checkout@*` step, or upload a scoped path that excludes `.git` (e.g. `path: dist/` instead of `path: .`). When push is required, scope the token with an explicit `permissions:` block.",
				Role:        control.RolePrivilege,
			},
		},
	}
}
