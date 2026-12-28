package control

func CollidingRefsIssues() []Issue {
	return []Issue{
		{
			Code:              "ISSUE-402",
			Setting:           "colliding_refs",
			Severity:          SeverityMedium,
			Title:             "Reference collides with both a tag and a branch",
			Description:       "An external CI reference is pinned to a name that exists upstream **as both a tag and a branch** (classic case: a tag `v1` kept in parallel with a branch `v1`). This covers GitHub Actions `uses:` refs and GitLab `include:` project `ref:` / component `@version` refs. The platform resolves the tag first, so today the pinned, tagged revision runs, but a maintainer rename, a typo, or a parameter that drops a character can switch the binding to the branch, which tracks every push. The ambiguity makes the reference fundamentally unreliable: the reviewer cannot tell from the YAML alone which of the two upstream revisions will execute, and the referenced code runs in the pipeline with its secrets and tokens.",
			Remediation:       "Pin the reference to a 40-character commit SHA (preferred), which is unambiguous. Alternatively, ask the upstream maintainer to remove one of the two colliding refs; keeping both is a supply-chain landmine for every caller.",
			NestedRemediation: "Pin the outermost action to a commit SHA whose chain pins this reference by SHA, or vendor the chain into `./.github/actions/` and pin it there. The ambiguous ref sits in a container you do not edit (the finding names it), so ask its maintainer to pin it.",
			Role:              RoleEntry,
			EntryKind:         EntryMutableDependency,
		},
	}
}

func DebugTraceIssues() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-203",
			Setting:     "debug_trace",
			Severity:    SeverityCritical,
			Title:       "Pipeline enables CI debug trace",
			Description: "The pipeline has CI_DEBUG_TRACE or CI_DEBUG_SERVICES enabled, which exposes all secret variables in the job log output. This is a critical security risk in production pipelines.",
			Remediation: "Remove or set CI_DEBUG_TRACE and CI_DEBUG_SERVICES to 'false' in your .gitlab-ci.yml variables section. These should only be used temporarily for debugging and never committed.",
			Role:        RolePrivilege,
		},
	}
}

func UnverifiedScriptsIssues() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-411",
			Setting:     "unverified_scripts",
			Severity:    SeverityHigh,
			Title:       "Unverified script execution",
			Description: "A CI/CD job executes a script without integrity verification: pipe-to-shell (curl | bash), download-then-exec, redirect-then-exec, base64-decode-to-shell (Megalodon-style), or any command piped into bash/sh. An attacker can exfiltrate CI secrets via a compromised URL or obfuscated inline payload.",
			Remediation: "Download scripts to a file, verify checksum or signature on the same line, then execute. Avoid piping remote or encoded content directly into a shell. Vendor scripts in-repo or use trusted package managers.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
	}
}

func DockerInDockerIssues() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-412",
			Setting:     "docker_in_docker",
			Severity:    SeverityHigh,
			Title:       "Docker-in-Docker service detected",
			Description: "A CI/CD job uses a Docker-in-Docker (dind) service. On shared runners running in privileged mode, this enables container escape, lateral movement, and access to secrets from other jobs on the same runner.",
			Remediation: "Replace Docker-in-Docker with a safer alternative such as Kaniko or Buildah for building container images. These tools do not require privileged mode and avoid the security risks of running a Docker daemon inside a CI container.",
			Role:        RolePrivilege,
		},
		{
			Code:        "ISSUE-413",
			Setting:     "docker_in_docker",
			Severity:    SeverityHigh,
			Title:       "Docker-in-Docker with insecure daemon configuration",
			Description: "A CI/CD job uses Docker-in-Docker with an insecure daemon configuration. Setting DOCKER_TLS_CERTDIR to an empty string or using DOCKER_HOST with tcp://...:2375 disables TLS encryption between the CI job and the Docker daemon, allowing network-level eavesdropping and command injection.",
			Remediation: "If Docker-in-Docker is required, ensure TLS is enabled: do not set DOCKER_TLS_CERTDIR to an empty string, and use tcp://docker:2376 (TLS) instead of tcp://docker:2375 (plaintext). Prefer Kaniko or Buildah to avoid this pattern entirely.",
			Role:        RolePrivilege,
		},
	}
}

func WeakenedSecurityJobsIssues() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-410",
			Setting:     "weakened_security_jobs",
			Severity:    SeverityCritical,
			Title:       "Security job weakened",
			Description: "A security job has been weakened, so a critical scan can fail unnoticed or not run at all. On GitHub, the job has continue-on-error: true. On GitLab, it has allow_failure: true, when: manual, or rules overridden with when: never or when: manual.",
			Remediation: "Let security jobs run automatically and fail the pipeline. On GitHub, remove continue-on-error: true. On GitLab, remove allow_failure: true and when: manual, and do not override rules with when: never or when: manual.",
			Role:        RoleGate,
		},
	}
}

func AuthorizedRunnersIssues() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-511",
			Setting:     "authorized_runners",
			Severity:    SeverityHigh,
			Title:       "Job runs on a runner that is not authorized",
			Description: "A job the rule applies to (by default a job that reads secrets) asks for a runner outside the authorized list: it satisfies no authorized entry, asks for a forbidden label, or can be picked up by a runner GitHub or GitLab.com operates. Its secrets, signing keys and OIDC tokens then reach infrastructure the organization does not control.",
			Remediation: "Route the job to an authorized runner: on GitLab set its tags:, on GitHub its runs-on: labels or group, to a runner listed in .plumber.yaml under github.pipeline.authorized_runners.authorized_runners or gitlab.ci.runners.authorized_runners.authorized_runners, without a forbidden label. If the runner is one of yours, add it to authorized_runners.",
			Role:        RoleHygiene,
		},
		{
			Code:        "ISSUE-512",
			Setting:     "authorized_runners",
			Severity:    SeverityHigh,
			Title:       "Job's runner cannot be known before it runs",
			Description: "A job the rule applies to asks for a runner through an expression (a $VARIABLE in GitLab tags:, an input or variable in GitHub runs-on:), and whether it is authorized depends on the value the expression takes at run time. A variable is exactly how the runner rule would be bypassed.",
			Remediation: "Write the job's runner as literal labels (GitLab tags:, GitHub runs-on:), or keep the expression inside a label an authorized entry covers whatever its value (runs-on=${{ github.run_id }} under runs-on=*). A matrix value is expanded and judged per combination.",
			Role:        RoleHygiene,
		},
	}
}
