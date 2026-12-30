package control

func CollidingRefsIssues(code string) []Issue {
	return []Issue{
		{
			Code:              code,
			OldCode:           "ISSUE-402",
			Setting:           "colliding_refs",
			Severity:          SeverityMedium,
			Title:             "Reference collides with both a tag and a branch",
			Fix:               "use the full commit SHA",
			OWASP:             OWASPDependencyChain,
			CWE:               CWE706,
			Description:       "An external CI reference is pinned to a name that exists upstream **as both a tag and a branch** (classic case: a tag `v1` kept in parallel with a branch `v1`). This covers GitHub Actions `uses:` refs and GitLab `include:` project `ref:` / component `@version` refs. The platform resolves the tag first, so today the pinned, tagged revision runs, but a maintainer rename, a typo, or a parameter that drops a character can switch the binding to the branch, which tracks every push. The ambiguity makes the reference fundamentally unreliable: the reviewer cannot tell from the YAML alone which of the two upstream revisions will execute, and the referenced code runs in the pipeline with its secrets and tokens.",
			Remediation:       "Pin the reference to a 40-character commit SHA (preferred), which is unambiguous. Alternatively, ask the upstream maintainer to remove one of the two colliding refs; keeping both is a supply-chain landmine for every caller.",
			NestedRemediation: "Pin the outermost action to a commit SHA whose chain pins this reference by SHA, or vendor the chain into `./.github/actions/` and pin it there. The ambiguous ref sits in a container you do not edit (the finding names it), so ask its maintainer to pin it.",
			Role:              RoleEntry,
			EntryKind:         EntryMutableDependency,
		},
	}
}
