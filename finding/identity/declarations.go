package identity

import (
	"slices"
	"sort"
)

// declarations maps every registered ISSUE code to the ordered field names
// that identify one finding instance of that code across runs. This table IS
// recipe v4: Of reads it, Fingerprint hashes exactly what Of selected, and
// the platform reads the same table through this package.
//
// Reserved names file, job and message read the canonical finding fields;
// every other name reads the Data bag. Declared order is hash order, so
// reordering an entry re-keys that code as surely as changing its fields.
// The parity test keeps this table and control/codes.go identical; the
// policies harness proves every entry is emitted for real.
//
// Generated 2026-08-12 from the measured v3 selection
// (docs/superpowers/plans/2026-08-12-identity-measured.json), then corrected;
// the corrections are documented in docs/FINGERPRINT.md under recipe v4.
//
// Entries tagged "(benched, not yet live...)" are controls benched on every
// provider they apply to. Their identity is chosen from what the rule emits
// today, but a benched control's emission can still shift before it ships, so
// the declaration is provisional: revisit it when the control unbenches (a
// change then is a deliberate re-key, bump RecipeVersion).
//
// Corrections applied on top of the mechanical measurement transliteration:
//
//   - The 29 GitHub controls that measured v3SubjectKey "message" no longer
//     key on prose. Each now keys on a structured subject the rule emits
//     (uses / variableName / condition / ecosystem), or on canonical
//     coordinates alone where the finding is inherently one per job
//     ({file, job}), one per workflow file ({file}), or one per repository
//     ({}, the code alone). No declared code falls back to message now; the
//     recipe keeps message only as the backstop for a code with no
//     declaration at all (unreachable while the parity test is green).
//   - ISSUE-402 (ref confusion) has two deny blocks under one code: a GitHub
//     `uses:` surface and a GitLab `include:` surface (which deliberately
//     omits job). Declares the union {uses, includePath} in subjectKeys
//     priority order so either surface's finding identifies correctly; the
//     other surface's keys contribute deterministic empty pairs.
//   - ISSUE-714 / ISSUE-715 (action mutable remote exec, "exec" / "obfuscated"
//     tiers) each have a producer-side signal (the scanned repo IS the
//     action) that sets job="" and uses="", which is why the measurement
//     recorded a v3 conflict against "message". message is deliberately
//     NOT added to their declaration: policies/action_mutable_remote_exec.rego
//     builds the producer-side signal from input.pipeline.selfActionMutableExec,
//     a single value, not a collection, so at most one such finding exists
//     per scan per tier -- there is no same-run collision for message to
//     prevent, and adding it would tie that finding's identity to prose
//     wording for no discriminating benefit. The producer-side finding
//     therefore hashes as code+empty pairs, deterministically, same as
//     ISSUE-716 (the third tier of the same signal split, which the
//     measurement happened not to conflict on but which shares the identical
//     mechanism).
//   - 16 codes whose subject is a GitHub Action `uses:` reference (307, 402,
//     421, 701, 702, 703, 705, 707, 708, 709, 711, 713, 714, 715, 716, 804)
//     declare a trailing "step", even though the measurement recorded
//     sawStep=false for all 66 codes without exception. That is a coverage
//     gap in the measurement, not a production fact: the measurement only
//     observed policies/rules_test.go's hand-built fixtures, none of which
//     populate ir.Action.Name, so enrichFindingsWithJobLocation (engine.go)
//     never had a named step to resolve during that run. The mechanism is
//     real and load-bearing -- internal/engine/opa/step_resolution_test.go
//     exercises it directly for ISSUE-713/ISSUE-701/ISSUE-801, and every one
//     of the 16 codes' Rego rules sets "line" from the specific job.uses[]
//     action entry (object.get(action, "line", 0)), which is the exact
//     precondition enrichFindingsWithJobLocation matches on. Dropping "step"
//     from these declarations would silently re-collapse the grafana/grafana
//     same-action-referenced-twice-in-one-job collision that RecipeVersion 1
//     introduced the step discriminator to fix. No other declared key gets
//     this correction: enrichFindingsWithJobLocation only resolves a step
//     when Job is non-empty, and the two non-"uses" codes whose rules also
//     set an explicit "line" (ISSUE-403 from an include's originLine,
//     ISSUE-706 from a Dockerfile FROM line) both measured sawJob=false, so
//     the resolver's own `if f.Job == "" { continue }` guard makes step
//     resolution unreachable for them regardless.
var declarations = map[string][]string{
	// Untrusted image source: keyed on the image repository (registry/name, no tag) so a tag bump on the same untrusted image does not re-key.
	"ISSUE-101": {"file", "job", "imageRepo"},
	// Forbidden container image tag: keyed on the image reference (link).
	"ISSUE-102": {"file", "job", "link"},
	// Image not pinned by digest: keyed on the image repository (registry/name, no tag) so a tag bump on a still-digestless image does not re-key.
	"ISSUE-103": {"file", "job", "imageRepo"},
	// CI/CD settings variable not protected: keyed on the variable identity (settings-level, no file or job), mirroring the platform IdOnly (Name/Type/Environment).
	"ISSUE-201": {"variableName", "variableType", "environment"},
	// CI/CD settings variable not masked: keyed on the variable identity (settings-level, no file or job), same shape as ISSUE-201.
	"ISSUE-202": {"variableName", "variableType", "environment"},
	// CI debug trace enabled: keyed on the variable name.
	"ISSUE-203": {"file", "job", "variableName"},
	// Unsafe variable expansion: keyed on the variable name.
	"ISSUE-204": {"file", "job", "variableName"},
	// Job overrides a controlled variable: keyed on the variable name.
	"ISSUE-205": {"file", "job", "variableName"},
	// Template injection in a script: one finding per job (set-deduped), keyed on the job.
	"ISSUE-207": {"file", "job"},
	// Deprecated workflow commands re-enabled: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-208": {"file", "job"},
	// Untrusted content written to $GITHUB_ENV/$GITHUB_PATH: keyed on the bound variable name.
	"ISSUE-209": {"file", "job", "variableName"},
	// Gates behaviour on a spoofable actor check: keyed on the condition (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-210": {"file", "job", "condition"},
	// Unsound `if:` condition: keyed on the condition (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-211": {"file", "job", "condition"},
	// `contains()` built-in misused: keyed on the condition (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-212": {"file", "job", "condition"},
	// Whole `github` context serialised: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-213": {"file", "job"},
	// Package installed without a pinned version: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-214": {"file", "job"},
	// Maintainer-adjacent template in a shell script: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-215": {"file", "job"},
	// Reusable workflow called with `secrets: inherit`: keyed on the called workflow ref (uses).
	"ISSUE-302": {"file", "job", "uses"},
	// Secret via fromJSON bypasses log redaction: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-303": {"file", "job"},
	// Deploy/release job with no `environment:` gate: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-305": {"file", "job"},
	// App token issued without revocation: keyed on the token action ref (uses) (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-306": {"file", "job", "uses"},
	// Checkout persists credentials, latent: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-307": {"file", "job", "uses", "step"},
	// Secret accessed via a dynamic index: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-308": {"file", "job"},
	// Whole secrets context exported: one per job, keyed on the job.
	"ISSUE-309": {"file", "job"},
	// Persisted checkout credentials packed into an uploaded artifact: same
	// key as ISSUE-307, which it escalates from. A job can check out twice
	// and pack both, so the action ref has to separate them; keying on the
	// job alone would report one of the two and silently drop the other.
	"ISSUE-310": {"file", "job", "uses", "step"},
	// Hardcoded job: keyed on the hardcoded job name.
	"ISSUE-401": {"file", "job", "hardcodedJob"},
	// Ref collides with a tag and a branch: union of the GitHub `uses` and GitLab `includePath` surfaces (see note above).
	"ISSUE-402": {"file", "job", "uses", "includePath", "step"},
	// Outdated include/template: keyed on the include path.
	"ISSUE-403": {"file", "job", "includePath"},
	// Forbidden include version: keyed on the include path.
	"ISSUE-404": {"file", "job", "includePath"},
	// Missing required template: ONE finding per rule evaluation (row 107), the code alone is the
	// identity; the missing entries travel as data (missingGroups, one list per alternative) and
	// never re-key the issue, so a dismissal survives changes to the missing set.
	"ISSUE-405": {},
	// Forbidden override of a required template: keyed on the template path and
	// on the override fingerprint (row 85), the digest of the override content.
	// The path alone made every override of one template the same issue forever,
	// so a decision taken on one override silently carried over to whatever the
	// override became next. With the fingerprint in the key, the identity moves
	// exactly when the overriding content moves, and only then.
	"ISSUE-406": {"file", "job", "templatePath", "overrideFingerprint"},
	// Missing required component: ONE finding per rule evaluation (row 107), the code alone is the
	// identity; the missing entries travel as data (missingGroups, one list per alternative) and
	// never re-key the issue, so a dismissal survives changes to the missing set.
	"ISSUE-408": {},
	// Forbidden override of a required component: keyed on the component path and
	// on the override fingerprint (row 85), for the reason given on ISSUE-406.
	"ISSUE-409": {"file", "job", "componentPath", "overrideFingerprint"},
	// Security job weakened: keyed on the weakening token (detail = allow_failure / when_manual / rules_override), a stable token, NOT the prose reason.
	"ISSUE-410": {"file", "job", "detail"},
	// Unverified script execution: keyed on the script line.
	"ISSUE-411": {"file", "job", "scriptLine"},
	// Docker-in-Docker service: keyed on the service image.
	"ISSUE-412": {"file", "job", "serviceImage"},
	// Docker-in-Docker with an insecure daemon: one finding per job, keyed on the job (detail was prose; the finding is one-per-job so it needs no discriminator).
	"ISSUE-413": {"file", "job"},
	// Untrusted CI/CD component source: keyed on the component path, like ISSUE-408/409; an include is not a job, so job stays a deterministic empty pair (assertNoJob pins that).
	"ISSUE-414": {"file", "job", "componentPath"},
	// Untrusted `run:` step function source: keyed on the function ref (link); step discriminates two steps in one job referencing the same function.
	"ISSUE-415": {"file", "job", "link", "step"},
	// Required action/workflow missing: ONE finding per rule evaluation (row 107), the code alone is
	// the identity; the missing entries travel as data (missingGroups, one list per alternative) and
	// never re-key the issue, so a dismissal survives changes to the missing set.
	"ISSUE-417": {},
	// Workflow has no `concurrency:` block: one finding per workflow file, keyed on the file (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-418": {"file"},
	// Known misfeature pattern (checkout dir uploaded as artefact): one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-419": {"file", "job"},
	// Script obfuscation: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-420": {"file", "job"},
	// Publish relies on a static token, not OIDC: keyed on the action ref (uses); step separates a reused action (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-421": {"file", "job", "uses", "step"},
	// Branch protection missing: keyed on the branch name.
	"ISSUE-501": {"file", "job", "branchName"},
	// MR approval rule below the configured minimum: keyed on the rule's stable GitLab ID. The renameable rule name is data only; keying on the ID keeps a rename from re-keying the finding, per the #370 volatile-field discipline (the platform IdOnly used the renameable name — corrected here).
	"ISSUE-502": {"approvalRuleId"},
	// MR approval settings not compliant: singleton finding (one per project); the platform IdOnly was empty, so the identity is the code alone. Deliberate consequence: changing WHICH settings deviate does not re-key the finding.
	"ISSUE-503": {},
	// No approval rule covers all protected branches: singleton finding (one per project); the platform IdOnly was empty, so the identity is the code alone.
	"ISSUE-504": {},
	// Branch protection not compliant: keyed on the branch name.
	"ISSUE-505": {"file", "job", "branchName"},
	// MR settings not compliant: singleton finding (one per project); the platform IdOnly was empty, so the identity is the code alone. Deliberate consequence: changing WHICH settings deviate does not re-key the finding.
	"ISSUE-506": {},
	// Tag pattern not protected: one finding per configured tag pattern, keyed on the pattern; with no pattern configured, one finding keyed on the provider's all-tags target (`~ALL` on GitHub, `*` on GitLab). Which protections are missing is data only, so tightening one of them does not re-key the finding.
	"ISSUE-510": {"tagPattern"},
	// Project member quota: one finding per role outside its bounds, keyed on the role name (owner, maintainer, developer, total). The counts and bounds are data: a change in how far outside the quota a role sits does not re-key the finding. Same identity as the v1 platform's role-quota issue.
	"ISSUE-507": {"role"},
	// Job runs on a runner that is not authorized: one finding per job and runner it asks for (one per matrix combination asking for a different runner), keyed on the runner (its labels, then its group, as written). Why the runner is refused is data only.
	"ISSUE-511": {"file", "job", "runner"},
	// Job's runner cannot be known before it runs: keyed like ISSUE-511, on the job and the runner as written.
	"ISSUE-512": {"file", "job", "runner"},
	// Security policy project not linked: singleton finding (one per project); the platform IdOnly was empty, so the identity is the code alone.
	"ISSUE-601": {},
	// Workflow has no explicit name: one finding per workflow file, keyed on the file (benched, not yet live: declaration provisional, revisit on unbench). Renumbered from 601 when the security-policy control took 601 (#417).
	"ISSUE-422": {"file"},
	// Workflow file could not be parsed as a workflow: one finding per workflow file, keyed on the file (#517).
	"ISSUE-423": {"file"},
	// Action not pinned by commit SHA: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-701": {"file", "job", "uses", "step"},
	// Reference missing from the workflow's lockfile entry: keyed like ISSUE-701 (#707).
	"ISSUE-718": {"file", "job", "uses", "step"},
	// Action in an archived repo: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-702": {"file", "job", "uses", "step"},
	// Action version has a published advisory: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-703": {"file", "job", "uses", "step"},
	// Container registry password hard-coded: one container per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-704": {"file", "job"},
	// Job granted cache write on an untrusted trigger: one cache-mode in effect per job, keyed on the job.
	"ISSUE-705": {"file", "job"},
	// Dockerfile FROM not pinned by digest: keyed on the base image (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-706": {"file", "job", "image"},
	// Pinned SHA not in the action's repo: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-707": {"file", "job", "uses", "step"},
	// Version comment does not match the SHA: keyed on the action ref (uses); step separates a reused action (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-708": {"file", "job", "uses", "step"},
	// Action pin is behind the latest release: keyed on the action ref (uses); step separates a reused action (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-709": {"file", "job", "uses", "step"},
	// Action duplicates a runner built-in: keyed on the action ref (uses); step separates a reused action (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-711": {"file", "job", "uses", "step"},
	// Release workflow produces unsigned artefacts: one per job, keyed on the job (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-712": {"file", "job"},
	// Action from an unauthorized source: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-713": {"file", "job", "uses", "step"},
	// Action runs mutable remote code (open): action ref (uses)+step; `message` excluded (see note above).
	"ISSUE-714": {"file", "job", "uses", "step"},
	// Action obfuscates a remote code fetch/exec: action ref (uses)+step; `message` excluded (see note above).
	"ISSUE-715": {"file", "job", "uses", "step"},
	// Action source could not be verified: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-716": {"file", "job", "uses", "step"},
	// Workflow has no `permissions:` block: one per job, keyed on the job.
	"ISSUE-801": {"file", "job"},
	// Dangerous workflow trigger: one per job, keyed on the job.
	"ISSUE-802": {"file", "job"},
	// Excessive workflow permissions: one per job, keyed on the job.
	"ISSUE-803": {"file", "job"},
	// pull_request_target checks out the PR head: keyed on the action ref (uses); step separates a reused action.
	"ISSUE-804": {"file", "job", "uses", "step"},
	// Dependabot re-enables insecure external exec: keyed on the ecosystem, per dependabot.yml (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-901": {"file", "ecosystem"},
	// Dependabot ecosystem has no cooldown: keyed on the ecosystem (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-902": {"file", "ecosystem"},
	// Workflows present but no dependency updater: one finding per repository, keyed on the code alone (singleton) (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-903": {},
	// No static-analysis scanner in CI: one finding per repository, keyed on the code alone (singleton) (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-904": {},
	// Repository has no SECURITY.md: one finding per repository, keyed on the code alone (singleton) (benched, not yet live: declaration provisional, revisit on unbench).
	"ISSUE-905": {},
	// mise (10xx). file is the mise config, or the lockfile for findings on
	// a lock entry; package is the tool key and platform the os-arch key.
	// No version: a bump must not re-key an unchanged finding.
	// mise config without its lockfile: one per config file.
	"ISSUE-1001": {"file"},
	// mise lockfiles turned off: one per config file.
	"ISSUE-1002": {"file"},
	// Tool request with no lock entry: keyed on the tool.
	"ISSUE-1003": {"file", "package"},
	// Locked download without checksum: keyed on the tool and platform.
	"ISSUE-1004": {"file", "package", "platform"},
	// Locked download with an untrusted provenance: keyed on the tool,
	// platform and provenance kind.
	"ISSUE-1005": {"file", "package", "platform", "provenance"},
	// Locked download without provenance: keyed on the tool and platform.
	"ISSUE-1006": {"file", "package", "platform"},
	// Required platform not locked: keyed on the tool and platform.
	"ISSUE-1007": {"file", "package", "platform"},
	// Lockfile format too old: one per lockfile.
	"ISSUE-1008": {"file"},
	// Tool only in .tool-versions: keyed on the tool.
	"ISSUE-1009": {"file", "package"},
	// No mise config while mise is required: one per repository.
	"ISSUE-1010": {},
	// Forbidden version request: keyed on the tool and the request, the
	// defect itself (a tool can list several versions).
	"ISSUE-1011": {"file", "package", "request"},
	// Version not readable statically: keyed on the tool and the request.
	"ISSUE-1012": {"file", "package", "request"},
	// Untrusted tool: keyed on the tool. No source: a shorthand whose lock
	// entry changes backend is the same finding.
	"ISSUE-1013": {"file", "package"},
	// Untrusted locked URL: keyed on the lockfile, the tool, the platform
	// and the URL.
	"ISSUE-1014": {"file", "package", "platform", "value"},
	// Untrusted URL replacement: keyed on the setting and its target.
	"ISSUE-1015": {"file", "setting", "value"},
	// Untrusted option: keyed on the tool, the option and its URL (two
	// requests of one tool can set the same option to different URLs).
	"ISSUE-1016": {"file", "package", "option", "value"},
	// Locked without download data: keyed on the tool, and the platform
	// when the entry has platform tables.
	"ISSUE-1018": {"file", "package", "platform"},
	// Committed local config: one per file.
	"ISSUE-1019": {"file"},
	// Required tasks missing: one finding per project, keyed on its config.
	"ISSUE-1017": {"file"},
}

// Declared returns the identity field names declared for code, and whether
// the code is declared at all. Callers get a copy: mutating the result must
// not re-key findings computed afterwards.
func Declared(code string) ([]string, bool) {
	d, ok := declarations[code]
	if !ok {
		return nil, false
	}
	out := make([]string, len(d))
	copy(out, d)
	return out, true
}

// DeclaredCodes returns every code the table declares, sorted, as a copy.
func DeclaredCodes() []string {
	out := make([]string, 0, len(declarations))
	for code := range declarations {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// optionalDeclarations (recipe 8) names, per code, the keys appended to the
// identity after the declared ones, only when the finding carries a non-empty
// value: a finding without them hashes as under recipe 7. via is the chain a
// nested uses entry was reached through (monorepo spec 2026-10-16 section 6),
// rendered outermost first, " > " separated. Only the uses-keyed GitHub codes
// whose rule can run on a nested entry carry it, including ISSUE-306 (App
// token issued without revocation: a nested wrapper that mints the token is
// a distinct finding from a direct one). ISSUE-302 stays out: its rule is
// job-level on a reusable call, and the caller-prefixed job name already
// separates one call path from another, so no chain is needed to tell two
// paths apart. ISSUE-419 also stays out by ruling, not oversight: it is
// keyed on the job alone, and a direct and a nested occurrence in one job
// are meant to stay one finding, the same semantic as two direct ones. The
// job-keyed codes otherwise keep their recipe 7 identity whatever the
// payload holds.
var optionalDeclarations = map[string][]string{
	"ISSUE-307": {"via"}, "ISSUE-310": {"via"}, "ISSUE-402": {"via"}, "ISSUE-421": {"via"},
	"ISSUE-701": {"via"}, "ISSUE-702": {"via"}, "ISSUE-703": {"via"}, "ISSUE-707": {"via"},
	"ISSUE-708": {"via"}, "ISSUE-709": {"via"}, "ISSUE-711": {"via"}, "ISSUE-713": {"via"},
	"ISSUE-714": {"via"}, "ISSUE-715": {"via"}, "ISSUE-716": {"via"}, "ISSUE-718": {"via"}, "ISSUE-804": {"via"},
	"ISSUE-306": {"via"},
}

// OptionalDeclared returns the optional identity keys of code (recipe 8), as
// a copy, and whether it has any.
func OptionalDeclared(code string) ([]string, bool) {
	d, ok := optionalDeclarations[code]
	if !ok {
		return nil, false
	}
	return slices.Clone(d), true
}
