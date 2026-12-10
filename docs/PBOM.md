# Pipeline Bill of Materials (PBOM)

> ⚠️ **EARLY STAGE FEATURE** ⚠️
>
> PBOM is a **new feature being built from the ground up**. Unlike traditional SBOMs for application code, there is no existing recognized standard for documenting CI/CD pipeline dependencies. Plumber is leading in this space.
>
> 📣 Your feedback shapes the future: [open an issue](https://github.com/getplumber/plumber/issues) with suggestions.

---

## Overview

A **PBOM (Pipeline Bill of Materials)** is an inventory of all dependencies used in a CI/CD pipeline. Think of it as an SBOM, but for your pipeline infrastructure instead of your application code. The inventory contents differ per provider:

| Provider | Container images | "Includes" equivalent |
|---|---|---|
| **GitLab** | `image:` + `services:` blocks across all jobs | GitLab CI components, templates, project includes, local includes, remote URL includes |
| **GitHub** | `container:` + `services:` blocks across all jobs | Third-party action references (`uses: owner/repo@ref`) and reusable-workflow calls (`jobs.<name>.uses: …/.github/workflows/x.yml@ref`) |

The same two output formats are produced on both providers:

| Format | Flag | Best for |
|--------|------|----------|
| **Plumber PBOM** | `--pbom <file>` | Detailed pipeline-specific inventory with compliance metadata |
| **CycloneDX SBOM** | `--pbom-cyclonedx <file>` | Integration with GitLab reporting, security tools (Grype, Trivy, Dependency-Track) |

```bash
# Generate both
plumber analyze --pbom pbom.json --pbom-cyclonedx pipeline-sbom.json
```

The provider stamped into the PBOM is auto-detected from the active analyzer (`gitlab` or `github`); see the [`project`](#project-object) section for the per-provider field shape.

---

## Why CycloneDX (Not SPDX)?

| Aspect | CycloneDX | SPDX |
|--------|-----------|------|
| **Primary focus** | Security & vulnerability tracking | License compliance & provenance |
| **Tool ecosystem** | Grype, Trivy, Dependency-Track | Good, but security tools prefer CycloneDX |
| **Component types** | Native `container` type fits our use case | Primarily software packages |
| **Format** | Clean JSON, easy to generate and parse | More complex, verbose |
| **Standardization** | OWASP project | ISO/IEC 5962:2021 |

CycloneDX was chosen because Plumber's primary use case is pipeline security, and the tools in the ecosystem (Gitlab, Grype, Trivy, Dependency-Track) have first-class CycloneDX support. SPDX export could be added as a future enhancement for license compliance use cases.

---

## Vulnerability Detection: What to Expect

🔬 **Important:** The PBOM will show **few to no vulnerabilities** in most scanners. This is expected and by design.

| Component Type | Example | Has CVEs in Public Databases? |
|----------------|---------|-------------------------------|
| Docker images | `golang:1.22`, `alpine:3.18` | Limited (image metadata only) |
| GitLab CI components | `gitlab.com/components/sast` | **No** |
| GitLab templates | `Security/SAST.gitlab-ci.yml` | **No** |
| Remote/local includes | Custom YAML files | **No** |
| GitHub Actions | `actions/checkout@<sha>` | **Limited.** GitHub's own [security advisories database](https://github.com/advisories) tracks Action-specific CVEs. Plumber's `actionsMustNotCarryKnownCVEs` control (default-on) checks every `uses:` against that DB at analysis time and stamps each affected include with `hasCve: true` plus its `advisories: [GHSA-…]` list. Generic CVE scanners do not. |
| GitHub reusable workflows | `myorg/shared/.github/workflows/x.yml` | **No** |

**Why?** GitLab CI templates and components are configuration files, not software packages. No vulnerability database (NVD, OSV, etc.) tracks CVEs for them. Docker image PURLs provide metadata-level lookups only, not the full vulnerability surface of the image contents.

**The PBOM's value today is inventory and visibility:**
- Know exactly what's in your pipeline
- Track versions and detect outdated components
- Compliance documentation (prove what tools your pipelines use)
- Drift detection over time (e.g., via Dependency-Track)

**For actual image vulnerability scanning**, scan the images directly:

```bash
trivy image golang:1.22
grype docker.io/library/golang:1.22
```

---

## Format 1: Plumber PBOM (`--pbom`)

The native Plumber PBOM format provides a detailed, pipeline-specific inventory with compliance metadata from the analysis.

### Structure

Top-level keys are emitted in this order (human-readable flow: context → aggregates → score → inventories):

```json
{
  "pbomVersion": "1.0.0",
  "generatedAt": "2026-02-09T15:26:20Z",
  "project": { ... },
  "summary": { ... },
  "plumberScore": { ... },
  "containerImages": [ ... ],
  "includes": [ ... ],
  "jobs": [ ... ],
  "capabilities": [ ... ]
}
```

### Top-Level Fields

| Field | Type | Description |
|-------|------|-------------|
| `pbomVersion` | string | PBOM specification version (currently `"1.0.0"`) |
| `generatedAt` | string | ISO 8601 timestamp of generation |
| `project` | object | Information about the analyzed project |
| `summary` | object | Aggregate statistics |
| `plumberScore` | object | Always present. Letter score (A–E), points (0–100), and severity counts (see below; per-code detail is exposed in the JSON `--output` only). The score has been emitted unconditionally since #218; `--score` is a deprecated no-op and `--score-point` only adds the per-code breakdown to stdout and the MR comment. |
| `containerImages` | array | All container images used in the pipeline |
| `includes` | array | All includes (components, templates, local, remote, project) |
| `jobs` | array | GitLab only. Per-job service images and runner tags. Omitted entirely when the run produced no pipeline model to read. |
| `capabilities` | array | GitLab only. What the pipeline's jobs do (built in: secret detection and secrets access), as the CLI recognized it. Omitted when nothing was recognized. |

### `project` Object

| Field | Type | Description |
|-------|------|-------------|
| `path` | string | Full project path (e.g., `mygroup/myproject` on GitLab, `owner/repo` on GitHub) |
| `provider` | string | `"gitlab"` or `"github"` — the analyzer that produced this PBOM |
| `url` | string | Provider host. Full URL on GitLab (`https://gitlab.com`); host or `host/api/v3` on GitHub |
| `id` | number | GitLab project ID. **GitLab-only** — omitted on the GitHub path |
| `gitlabUrl` | string | GitLab instance URL. **GitLab-only**, kept for backward compat with v0.2.x consumers; new readers should prefer `provider` + `url` |
| `branch` | string | Branch that was analyzed. Only present when `--branch` is specified. |

**GitLab example:**

```json
{
  "path": "mygroup/myproject",
  "id": 77812080,
  "provider": "gitlab",
  "url": "https://gitlab.com",
  "gitlabUrl": "https://gitlab.com"
}
```

**GitHub example:**

```json
{
  "path": "getplumber/plumber",
  "provider": "github",
  "url": "github.com"
}
```

### `containerImages[]` Array

On GitLab, hidden jobs (a name starting with `.`) are templates that never run: they are not listed in `jobs`, and an image only they name is not listed at all.

Each entry represents a Docker/OCI image used in a pipeline job. On GitHub, that covers a job's `container:` image and the images its `uses: docker://…` steps run, including the ones a composite action pulls in (flagged `nested`).

| Field | Type | Description |
|-------|------|-------------|
| `image` | string | Full image reference (e.g., `docker.io/library/golang:1.22`) |
| `registry` | string | Container registry (e.g., `docker.io`, `registry.gitlab.com`) |
| `name` | string | Image name without registry/tag (e.g., `golang`, `security-products/sobelow`) |
| `tag` | string | Image tag (e.g., `1.22`, `latest`). Omitted if no tag specified. |
| `jobs` | string[] | Pipeline jobs using this image |
| `unresolved` | bool | `true` when the reference still held a `$VARIABLE` after substitution (`image: $CI_REGISTRY_IMAGE:$TAG`), so `registry`, `name` and `tag` describe a placeholder rather than an image. Omitted when the reference resolved. The entry is still listed: the pipeline does declare it. Controls already abstain on such an image, which is why `authorized` and `forbiddenTag` are absent from it. |
| `nested` | bool | GitHub only. `true` when no job runs the image itself: every use is a `uses: docker://` step inside a composite action (an image also run directly stays direct). Omitted on a direct image. |
| `via` | string[] | GitHub only, on a nested image: the chain of actions it was reached through, outermost first (the first path seen when it is reached on several). Omitted on a direct image. |
| `authorized` | bool | Whether the image passes the authorized sources control. Only present when the control is enabled. |
| `forbiddenTag` | bool | Whether the image uses a forbidden tag. Only present when the control is enabled. |

**Example:**

```json
{
  "image": "docker.io/golangci/golangci-lint:latest",
  "registry": "docker.io",
  "name": "golangci/golangci-lint",
  "tag": "latest",
  "jobs": ["go_lint"],
  "authorized": true,
  "forbiddenTag": true
}
```

### `includes[]` Array

Each entry represents a CI/CD include dependency. Fields vary by include type: only relevant fields appear in the output. The `type` vocabulary is provider-scoped:

- **GitLab:** `"component"`, `"template"`, `"local"`, `"remote"`, `"project"`
- **GitHub:** `"action"` (third-party `uses: owner/repo@ref` step), `"reusableWorkflow"` (`jobs.<name>.uses: …/.github/workflows/x.yml@ref`)

| Field | Type | Description |
|-------|------|-------------|
| `type` | string | See vocabulary above |
| `location` | string | Path or URL of the include. For GitHub `action` entries: `owner/repo`. For `reusableWorkflow`: `owner/repo/.github/workflows/x.yml` |
| `project` | string | GitLab: source project path for `project` includes. GitHub: action owner (e.g., `actions`) for `action` entries. |
| `version` | string | Pinned version. For GitHub `action` entries: the ref the workflow pinned (typically a 40-char SHA). For GitHub `reusableWorkflow`: the ref after `@`. |
| `latestVersion` | string | GitLab: latest available release of the include. GitHub: the human-readable `# vX.Y.Z` comment annotation that lives next to the SHA in the workflow file (when present). |
| `upToDate` | bool | GitLab: whether the include is on its latest release. GitHub `action` entries: tri-state pinning indicator — `false` means the ref is **not** a 40-char SHA (i.e. unpinned, ISSUE-701 candidate). |
| `componentName` | string | GitLab `component` only |
| `fromCatalog` | bool | GitLab `component` only |
| `nested` | bool | GitLab: `true` when this include was pulled in by another include. GitHub: `true` when every use of the action or reusable workflow sits inside a composite action or a reusable workflow of another repository (a reference also used directly in a scanned workflow stays direct). |
| `via` | string[] | GitHub only, on a nested include: the chain of containers it was reached through, outermost first (the first path seen when it is reached on several). Omitted on a direct include. |
| `overridden` | bool | GitLab only: `true` when one or more of the include's jobs were overridden locally with forbidden CI/CD keywords. |
| `overriddenJobs` | array | GitLab only: details of which jobs are overridden and with which keywords. Only present when `overridden` is `true`. JSON uses camelCase (`overriddenJobs`, `overriddenKeys`), not snake_case. |
| `archived` | bool | GitHub `action` only. `true` when the action's upstream repository is archived (ISSUE-702 finding). Omitted when the GitHub API metadata enrichment did not resolve (no token, offline, non-GitHub action). |
| `hasCve` | bool | GitHub `action` only. `true` when the action's upstream repository carries at least one published advisory in the GitHub Advisory Database under the `actions` ecosystem (ISSUE-703 finding). Same omitted-when-unresolved contract as `archived`. |
| `advisories` | string[] | GitHub `action` only. GHSA IDs that triggered `hasCve`. Empty/omitted when `hasCve` is unset or false. |

Each entry in `overriddenJobs[]`:

| Field | Type | Description |
|-------|------|-------------|
| `jobName` | string | Name of the overridden job |
| `overriddenKeys` | string[] | CI/CD job keys redefined locally on top of the upstream include (the same “forbidden override” keywords Plumber uses for compliance, e.g., `script`, `image`, `rules`) |

**Example (component):**

```json
{
  "type": "component",
  "location": "gitlab.com/components/sast/sast",
  "version": "3.4.0",
  "latestVersion": "3.4.0",
  "upToDate": true,
  "componentName": "sast",
  "fromCatalog": true
}
```

**Example (overridden component):**

```json
{
  "type": "component",
  "location": "gitlab.com/components/secret-detection/secret-detection",
  "version": "2.2.0",
  "latestVersion": "2.2.0",
  "upToDate": true,
  "componentName": "secret-detection",
  "fromCatalog": true,
  "overridden": true,
  "overriddenJobs": [
    {
      "jobName": "secret_detection",
      "overriddenKeys": ["script"]
    }
  ]
}
```

**Example (local include):**

```json
{
  "type": "local",
  "location": ".gitlab/ci/test-jobs.yml"
}
```

**Example (GitHub action — pinned by SHA, with version comment):**

```json
{
  "type": "action",
  "location": "actions/checkout",
  "project": "actions",
  "version": "de0fac2e4500dabe0009e67214ff5f5447ce83dd",
  "latestVersion": "v6.0.2"
}
```

**Example (GitHub reusable workflow):**

```json
{
  "type": "reusableWorkflow",
  "location": "myorg/shared/.github/workflows/release.yml",
  "version": "v1.2.0"
}
```

### `jobs[]` Array

Hidden GitLab jobs (a name starting with `.`) are templates, not jobs, and are never listed.

**GitLab only.** One entry per job that asks a runner for something of its own: a service image started alongside the job, a runner tag that decides which runner picks the job up, or both. Jobs that carry neither are not listed, and the whole key is omitted (never an empty array) when the run produced no pipeline model to read - an empty array would read as "this pipeline uses no service and no runner tag", which is a claim a run that never looked cannot make.

Entries are sorted by job name, so two runs over the same pipeline produce the same document.

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | The job name, exactly as the pipeline declares it |
| `services` | array | The job's `services:` images, each split the way `containerImages[]` is (see below). A blank entry (`services: [""]`, `services: [{name: ""}]`) names nothing and is skipped. Omitted when the job declares none. |
| `runnerTags` | string[] | The job's `tags:` keyword, read off the merged configuration (a tag inherited from `default:` counts, unless the job sets its own or its `inherit:` turns it off), trimmed, de-duplicated and sorted. Omitted when the job names no tag. |

Each entry in `services[]` is an image reference with no compliance verdict attached (the `authorized` / `forbiddenTag` flags live on `containerImages[]`, which is pipeline-level):

| Field | Type | Description |
|-------|------|-------------|
| `image` | string | The full reference, rebuilt from the parts below |
| `registry` | string | Registry host, when the collector resolved one |
| `name` | string | Image name |
| `tag` | string | Tag, when the reference carries one |
| `digest` | string | Digest, when the reference is pinned by one |
| `unresolved` | bool | Same meaning as on `containerImages[]`: the reference held a `$VARIABLE`. Omitted when it resolved. |

**Example:**

```json
{
  "name": "integration-test",
  "services": [
    {
      "image": "docker:24.0.5-dind",
      "name": "docker",
      "tag": "24.0.5-dind"
    }
  ],
  "runnerTags": ["docker", "linux"]
}
```

The CycloneDX export does not carry `jobs[]`: a runner tag is not a component, and a service image is already published as one through the pipeline's container images.

### `capabilities[]` Array

**GitLab only.** One entry per job and capability: what the job does, the tool it does it with, and the evidence the match rests on. A capability is a name you declare (or the CLI's built-in list declares, `secret_detection` and `secrets_access`) with recognizers: glob patterns over what the CLI already parsed (the job's image, the include that defined it, its `artifacts:reports`, its own script lines) and over the shell scripts the job calls in the checkout. The key is omitted when nothing was recognized.

Entries are sorted by job name, then by kind, so two runs over the same pipeline produce the same document. Hidden jobs (a name starting with `.`) are never listed: they never run on their own, and a job that extends one is judged under its own name. A job that matches two capabilities yields two entries.

| Field | Type | Description |
|-------|------|-------------|
| `kind` | string | The capability's declared name (`secret_detection`, or a name you declared) |
| `job` | string | The job name, exactly as the pipeline declares it |
| `tool` | string | The matching recognizer's `tool` when it declares one (`gitleaks`, `betterleaks`, `trufflehog`, `detect-secrets`, `ggshield`, `gitlab-secret-detection` for `secret_detection` in the built-in list; `vault`, `aws-secrets-manager`, `gcp-secret-manager` and the other secret stores for `secrets_access`), else the pattern that matched (`*gitleaks*`) |
| `evidence` | string | The recognizer field that matched. Closed vocabulary: `images`, `gitlab_include_template`, `gitlab_include_component`, `gitlab_include_project`, `gitlab_report_types`, `commands`, `wrapper_script` |

**Declaring capabilities.** The schema is the same in `.plumber.yaml`, in the platform's capabilities setting (as JSON) and in the CLI's built-in list:

```yaml
capabilities:
  - name: secret_detection
    recognizers:
      - tool: gitleaks                       # optional, shown as the entry's tool
        images: ["*zricethezav/gitleaks*"]
        commands: ["*gitleaks*"]
      - tool: gitlab-secret-detection
        images: ["registry.gitlab.com/security-products/secrets*"]
        gitlab_report_types: ["secret_detection"]
        gitlab_include_template: ["Jobs/Secret-Detection*"]
        gitlab_include_component: ["*/secret-detection/*"]
```

A name is 1 to 64 bytes of lowercase letters, digits, underscore or hyphen, unique within the list. A recognizer carries an optional `tool` (1 to 64 bytes) and any of the ten pattern lists (`images`, `gitlab_include_template`, `gitlab_include_component`, `gitlab_include_project`, `gitlab_report_types`, `gitlab_keywords`, `github_actions`, `github_permissions`, `github_expressions`, `commands`; the `wrapper_script` subject reuses `commands`), at least one pattern in all. Bounds: 50 capabilities, 32 recognizers per capability, 64 patterns per field, 1 to 256 bytes per pattern. In `.plumber.yaml` an unknown key is refused by name, so a typo never silently disables a recognizer; in the list the platform serves, a key this CLI does not know yet (a field of a newer platform) is ignored and the fields it knows are kept, and a recognizer left without any pattern this CLI knows is dropped (one debug line) while the rest of the list stays in force.

**The globs.** `*` matches any run of characters, `/` included, `?` one character, `[...]` a class (`[a-z]`, negated by `[!...]` or `[^...]`, a `]` first in it literal), `\x` the character `x`. Matching is case-sensitive and on the whole subject: `*gitleaks*` matches `gitleaks detect`, `gitleaks` alone does not. A pattern in `.plumber.yaml` that is not a valid glob (an unclosed class, a trailing backslash) is skipped with one warning; the rest of the list stays in force. A match costs at most the length of the subject times the length of the pattern, whatever the pattern.

**The seven subjects**, in the order a recognizer's fields are tried (the first field that matches names the evidence, so a job whose image and script both say gitleaks records `images`):

- `images`: the job's image as `<registry>/<name>`, tag and digest stripped, a Docker Hub short name expanded (`zricethezav/gitleaks:v8` is `docker.io/zricethezav/gitleaks`); and the image of a `docker run`, `podman run` or `nerdctl run` script line, the first argument after `run` that is neither a flag nor a flag's value (a flag written with `=` and the boolean ones such as `--rm` or `-it` take no value, any other flag takes the next argument; the arguments after the image are the container's command).
- `gitlab_include_template`: the template path as written in the `include: template:` entry that defines the job (`Jobs/Secret-Detection.gitlab-ci.yml`).
- `gitlab_include_component`: the component source of the `include: component:` entry that defines the job, as `host/path/name` with the `@version` stripped, so a pattern never names a version.
- `gitlab_include_project`: the project path of the `include: project:` entry that defines the job, as written (`security/ci-templates`), without the `ref` and without the `file`, so a pattern names the project whatever file or version it serves.
- `gitlab_report_types`: each key of the job's `artifacts:reports` (`secret_detection`). A job that only re-publishes a report it did not produce matches too: the subject is the declaration, not the run.
- `commands`: each line of the job's `before_script`, `script` and `after_script`, an entry split on newlines first (a `- |` block holds several lines), an unquoted `#` comment removed, surrounding whitespace trimmed. The line is matched whole: the pattern sees the text inside `sh -c "..."` or after `env`, `sudo` or a launcher anyway, so nothing is unwrapped. A `make` target is not followed.
- `wrapper_script`: a script line whose command (after an optional `sh`, `bash`, `source` or `.`, the launcher's own options skipped, such as `-x`, `-eu` or `-euo pipefail`, up to a `-c` which still yields no wrapper) is a relative path under the repository ending in `.sh` or `.bash` (`./ci/scan.sh`, `bash scripts/scan.sh`, `bash -x ci/scan.sh`, `cd ci && ./scan.sh`, every such call of the job, not only the first; a `cd` chain is followed for 16 steps and 1024 bytes of directory at most); the script's lines, comments removed, are matched against the recognizer's `commands`. One level only (a script called by the script is not read), at most 256 KiB per script. A script that is absent, outside the root, unreadable or over the cap yields no evidence and never fails the run. Scripts are read only when the checkout the CLI runs in is the analyzed project itself, at the analyzed ref (a CI job of that project on that branch); otherwise, including a local run or a run that names another project with `--project`, this subject is off, so a script of one repository never becomes evidence for another.

**The provider fields.** Four more fields reveal what a glob over a script line cannot see. They are tried after `gitlab_report_types` and before `commands`, in this order:

- `gitlab_keywords`: the name of each keyword of a GitLab job's own block (`secrets`, `id_tokens`). A keyword inherited from `default:` is not read: it reaches every job, so it tells nothing about what one job does.
- `github_actions`: each `uses:` reference of a GitHub job, `@ref` stripped and lowercased (the patterns are lowercased too, so `HashiCorp/vault-action` matches): its steps, the steps of the composite actions they pull in, and the reusable workflow a caller job runs (`hashicorp/vault-action`).
- `github_permissions`: the token permissions of the job's own `permissions:` block, one `<scope>:<level>` each (`id-token:write`); `write-all` and `read-all` count as every scope at that level. A workflow-level block is not read: it grants every job the same scopes, so it tells nothing about what one job does.
- `github_expressions`: each context reference a `${{ }}` expression of the job reads, as a dotted path (`secrets.VAULT_TOKEN`; `secrets['VAULT_TOKEN']` reads the same), or the bare context name when the whole context is read (`toJSON(secrets)`, `secrets[matrix.name]` give `secrets`). The texts read are the job's scripts, every `env` value of the workflow, the job and its steps (a name a later step reuses does not hide the earlier value), its `if:` conditions, its step inputs, its container and service registry passwords, and the inputs and secrets it hands a reusable workflow; `secrets: inherit` reads as `secrets`. `secrets.GITHUB_TOKEN` is left out: every job holds that token whatever its YAML says. A secret in the workflow-level `env:` counts for every job, unlike a workflow-level permissions block: the runner puts its value in each job's environment, while a permission is only a grant a job may never use.

These fields feed the controls, which see each job's capabilities in their input. They are not in this bill yet, which carries the seven evidence values above: a job only a provider field reveals is not listed, and a recognizer that also matches on a field above is listed with that field.

**Precedence.** Inside a recognizer, the fields in the order above; inside a capability, the recognizers in list order, the first that matches naming the tool. One entry per job and capability.

**The effective list.** In a standalone run, your list (the `capabilities` key of `.plumber.yaml`) is recognized first, then every built-in capability whose name your list does not declare. The order carries no meaning: the entries are sorted. A declaration with a built-in's name replaces that built-in whole (there is no merge of recognizers inside one name), so you can narrow `secret_detection` to your own tool, or switch it off with `name: secret_detection` and `recognizers: []`. In platform mode the served list IS the configuration, compiled exactly as served, with no built-in fill-in: the platform's own default is the built-in list itself (`plumber capabilities defaults`'s output), so an organization that has not touched the setting runs exactly like a standalone run, and an organization that clears it (`capabilities: []`) recognizes nothing at all, built-ins included. Your list comes from:

- in platform mode, the capabilities setting of your organization, served on the project context, compiled exactly as served. A `capabilities` key in `.plumber.yaml` is ignored, with one info line saying so. A platform that does not serve the field means the built-in list alone; a served list that does not decode or exceeds the bounds is not used, with one warning, and the run goes on with the built-in list.
- in a standalone run, the `capabilities` key of `.plumber.yaml`, the built-in list filling in every name it does not declare. A list with an unknown key, a value of the wrong type or a violation of the bounds is not used, with one warning naming the error, and the run goes on with the built-in list; the key never fails the configuration load.

`plumber capabilities defaults` prints the built-in list in this schema, ready to copy into `.plumber.yaml` and edit. `plumber config view` prints this effective list (a standalone run's own), under its `capabilities:` key, alongside the rest of the configuration.

The platform push carries the same list in its `bom` section, always as an array (`[]` when nothing was recognized), at most 500 entries; past that bound the whole `bom` section is left out of the push and the bound is named on stderr. The JSON `--output` report (and the hosted score service payload) carries it too, under its own top-level `capabilities` key, with the same `omitempty` rule as here: the key is absent, not `[]`, when nothing was recognized.

**Example:**

```json
{
  "kind": "secret_detection",
  "job": "secret-scan",
  "tool": "gitleaks",
  "evidence": "images"
}
```

The CycloneDX export does not carry `capabilities[]`: a capability is not a component.

### `summary` Object

All fields are always present (default to `0`). The provider-specific include counters are emitted as `0` on the other provider's path; CycloneDX consumers can ignore them.

| Field | Type | Description |
|-------|------|-------------|
| `totalImages` | number | Total container images found (both providers) |
| `uniqueRegistries` | number | Number of distinct container registries (both providers) |
| `totalIncludes` | number | Total includes of all types (both providers) |
| `components` | number | GitLab CI/CD component includes |
| `projectIncludes` | number | Cross-project file includes (GitLab) |
| `localIncludes` | number | Local file includes (GitLab) |
| `remoteIncludes` | number | Remote URL includes (GitLab) |
| `templates` | number | GitLab template includes |
| `actions` | number | GitHub third-party action references |
| `reusableWorkflows` | number | GitHub reusable-workflow calls |

### `plumberScore` Object (optional)

Always present; no flag is required. Field meanings and the exact formula (weights, log₂ growth, per-severity caps, Critical malus, letter thresholds) are documented in **[scoring.md](scoring.md)**. Issue severities per code follow the [issues](https://getplumber.io/docs/cli/issues/) documentation.

| Field | Type | Description |
|-------|------|-------------|
| `profileId` | string | Scoring profile identifier (e.g. `scoring-v3`) |
| `rawPoints` | number | Points (0–100) after severity losses, before Critical malus |
| `finalPoints` | number | Points (0–100) after Critical malus when applicable |
| `score` | string | Letter score `A`–`E` derived from final points (always set) |
| `criticalMalusApplied` | bool | Whether any Critical issue forced final points into the E band |
| `criticalMalusMax` | number | Maximum final points when Critical malus applies (30) |
| `counts` | object | Issue counts by severity: `critical`, `high`, `medium`, `low` |

---

## Format 2: CycloneDX SBOM (`--pbom-cyclonedx`)

The CycloneDX output follows the [CycloneDX 1.5 specification](https://cyclonedx.org/docs/1.5/json/) for compatibility with standard security tools.

The BOM always includes **metadata properties** (and duplicate properties on the root application component); no flag is required. Names use the `plumber:score-*` prefix for profile and counts, `plumber:points-*` for numeric points, and `plumber:score` for the letter:

| Property | Description |
|----------|-------------|
| `plumber:score-profile` | Scoring profile id |
| `plumber:points-raw` | Raw points (0–100), before Critical malus |
| `plumber:points-final` | Final points (0–100), after Critical malus |
| `plumber:score` | Letter score `A`–`E` (always emitted) |
| `plumber:score-count-critical` | Count of Critical issues |
| `plumber:score-count-high` | Count of High issues |
| `plumber:score-count-medium` | Count of Medium issues |
| `plumber:score-count-low` | Count of Low issues |
| `plumber:score-critical-malus` | `true` if Critical malus applied |

### Structure

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "serialNumber": "urn:uuid:...",
  "metadata": { ... },
  "components": [ ... ]
}
```

### Top-Level Fields

| Field | Type | Description |
|-------|------|-------------|
| `bomFormat` | string | Always `"CycloneDX"` |
| `specVersion` | string | CycloneDX spec version (`"1.5"`) |
| `version` | number | BOM version (always `1`) |
| `serialNumber` | string | Unique BOM identifier (URN UUID) |
| `metadata` | object | BOM metadata (timestamp, tool, subject) |
| `components` | array | All pipeline components |

### `metadata` Object

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | ISO 8601 generation timestamp |
| `tools[]` | array | Tool that generated the BOM (`plumber`) |
| `component` | object | The subject of the BOM (the project being analyzed) |

### `components[]` Array

Each component represents a pipeline dependency. Two categories:

#### Container Images → `type: "container"`

| Field | Type | Description |
|-------|------|-------------|
| `type` | string | `"container"` |
| `bom-ref` | string | Unique reference (e.g., `container:0`) |
| `name` | string | Image name |
| `version` | string | Image tag |
| `purl` | string | Package URL ([spec](https://github.com/package-url/purl-spec)) |

**PURL format for Docker images:**

```
pkg:docker/namespace/name@tag
pkg:docker/namespace/name@tag?repository_url=registry
```

Examples:
- `pkg:docker/library/golang@1.22` (Docker Hub official)
- `pkg:docker/golangci/golangci-lint@latest` (Docker Hub user)
- `pkg:docker/security-products/sobelow@6?repository_url=registry.gitlab.com` (GitLab registry)

#### Includes → mapped types

| Include Type | CycloneDX Type | Description |
|--------------|----------------|-------------|
| `component` | `library` | GitLab CI/CD components (reusable libraries) |
| `template` | `library` | GitLab CI templates (reusable pipeline libraries) |
| `local` | `file` | Local file includes |
| `remote` | `file` | Remote URL includes |
| `project` | `file` | Cross-project file includes |
| `action` | `library` | GitHub third-party actions (reusable libraries) |
| `reusableWorkflow` | `library` | GitHub reusable-workflow files (reusable pipeline libraries) |

**PURL format for includes:**

```
pkg:gitlab/org/component@version          (GitLab components)
pkg:gitlab/project/path/file@version      (GitLab project includes)
pkg:github/owner/repo@<sha-or-ref>        (GitHub actions)
pkg:github/owner/repo/.github/workflows/x.yml@ref   (GitHub reusable workflows)
pkg:generic/sanitized-location@version    (other types)
```

For GitHub actions the `version` field on the component is the actual ref the workflow pinned (typically a 40-char SHA when the project follows ISSUE-701 pinning); the `plumber:latest-version` property carries the human-readable `# vX.Y.Z` annotation when present.

### Custom Properties (`plumber:*`)

CycloneDX components carry Plumber-specific metadata as properties:

| Property | Applies To | Description |
|----------|------------|-------------|
| `plumber:registry` | containers | Container registry URL |
| `plumber:full-image` | containers | Full image reference |
| `plumber:jobs` | containers | Comma-separated list of jobs using this image |
| `plumber:authorized` | containers | `"true"` / `"false"` whether the image passes the authorized sources control |
| `plumber:forbidden-tag` | containers | `"true"` / `"false"` whether the image uses a forbidden tag |
| `plumber:include-type` | includes | Original include type (`component`, `template`, etc.) |
| `plumber:project` | includes | Source project for project includes |
| `plumber:latest-version` | includes | Latest available version |
| `plumber:up-to-date` | includes | `"true"` / `"false"` |
| `plumber:component-name` | includes | Component name |
| `plumber:from-catalog` | includes | `"true"` if from GitLab CI/CD Catalog |
| `plumber:nested` | includes, containers | `"true"` if nested include (GitLab and GitHub) or nested image (GitHub), see `nested` above |
| `plumber:via` | includes, containers | GitHub only. The chain of a nested include or image, `" > "` separated, outermost first |
| `plumber:overridden` | includes | GitLab only. `"true"` if the include's jobs are overridden with forbidden keywords |
| `plumber:overridden-job` | includes | GitLab only. `"jobName:key1,key2"` — one property per overridden job with its forbidden keys |
| `plumber:archived` | includes | GitHub `action` only. `"true"` / `"false"` — upstream repository archived state (ISSUE-702). |
| `plumber:has-cve` | includes | GitHub `action` only. `"true"` / `"false"` — at least one published advisory targets the action repository (ISSUE-703). |
| `plumber:advisories` | includes | GitHub `action` only. Comma-separated list of GHSA IDs that triggered `plumber:has-cve`. |
| `plumber:gitlab-url` | metadata.component | **GitLab only.** GitLab instance URL |
| `plumber:project-id` | metadata.component | **GitLab only.** GitLab project ID |
| `plumber:provider` | metadata.component | **GitHub only.** Always `"github"` — distinguishes the GitHub PBOM lineage from the historical GitLab one |
| `plumber:url` | metadata.component | **GitHub only.** GitHub host (`github.com` or a GHES host) |

---

## GitLab CI Integration

When using the Plumber component in GitLab CI, the CycloneDX output is automatically uploaded as a [GitLab CycloneDX report](https://docs.gitlab.com/ci/yaml/artifacts_reports/#artifactsreportscyclonedx). GitLab natively understands this format and will display the dependency list in the pipeline's **Licenses** tab (GitLab Ultimate) or as a downloadable artifact (all tiers).

```yaml
include:
  # pinned plumber version
  - component: gitlab.com/getplumber/plumber/plumber@v0.4.28
```

Both `plumber-pbom.json` (native PBOM) and `plumber-cyclonedx-sbom.json` (CycloneDX) are generated and stored as pipeline artifacts by default.

## GitHub Actions Integration

The official [Plumber GitHub Action](https://github.com/marketplace/actions/plumber-score) is the supported path — it downloads the release binary, verifies its checksum and build-provenance attestation, and exposes `output`, `pbom` and `pbom-cyclonedx` inputs. Prefer it:

```yaml
jobs:
  plumber:
    runs-on: ubuntu-24.04
    permissions:
      contents: read         # read workflow files + repo metadata
      # administration: read # uncomment if you also want ISSUE-505 (force-push, code-owner) evaluated
    steps:
      - uses: actions/checkout@<sha>   # pin via SHA per ISSUE-701
      # pinned plumber version
      - uses: getplumber/plumber@<sha>
        with:
          output: plumber-report.json
          pbom: plumber-pbom.json
          pbom-cyclonedx: plumber-cyclonedx-sbom.json
```

If you need to drive the binary yourself instead, run it directly from a workflow step and surface the artifacts via standard `actions/upload-artifact`. Note this path performs no checksum or attestation verification:

```yaml
jobs:
  plumber:
    runs-on: ubuntu-latest
    permissions:
      contents: read         # read workflow files + repo metadata
      # administration: read # uncomment if you also want ISSUE-505 (force-push, code-owner) evaluated
    steps:
      - uses: actions/checkout@<sha>   # pin via SHA per ISSUE-701
      - run: |
          # pinned plumber version
          curl -LO https://github.com/getplumber/plumber/releases/download/v0.4.28/plumber-linux-amd64
          chmod +x plumber-linux-amd64
          ./plumber-linux-amd64 analyze \
            --output plumber-report.json \
            --pbom plumber-pbom.json \
            --pbom-cyclonedx plumber-cyclonedx-sbom.json
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - uses: actions/upload-artifact@<sha>
        if: always()
        with:
          name: plumber-artifacts
          path: |
            plumber-report.json
            plumber-pbom.json
            plumber-cyclonedx-sbom.json
```

The CycloneDX file is the same shape as on GitLab — Dependency-Track, Grype, Trivy can ingest it directly.

---

## Tool Compatibility

The CycloneDX SBOM output has been tested with:

| Tool | Command | Notes |
|------|---------|-------|
| CycloneDX CLI | `cyclonedx validate --input-file sbom.json --input-format json` | Validates format correctness |
| Grype | `grype sbom:sbom.json` | Few/no vulns expected (see above) |
| Trivy | `trivy sbom sbom.json` | Few/no vulns expected (see above) |
| Dependency-Track | Upload via API or Web UI | Good for inventory tracking over time |

See [PBOM_TESTING.md](./PBOM_TESTING.md) for detailed setup and usage instructions for each tool.

---

## See Also

- [PBOM_TESTING.md](./PBOM_TESTING.md): Hands-on testing guide with security tools
- [CycloneDX 1.5 Specification](https://cyclonedx.org/docs/1.5/json/)
- [Package URL (PURL) Specification](https://github.com/package-url/purl-spec)
