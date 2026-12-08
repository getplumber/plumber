package main

// notes returns why each golden of test/v1/local differs from test/v0/local
// or is new, keyed by "<Test>/<row>". A golden that changes or appears needs
// a note here, and a note whose golden no longer differs must go: render
// fails on both.
func notes() map[string]string {
	return map[string]string{
		"TestAnalyze/analyze-bad-target": "The rewrite reads any target as `<host>/<path>`, so the error names " +
			"that shape instead of a GitLab project, on main's error line, as in `TestRoot/unknown-command`.",
		"TestAnalyze/analyze-github-no-token": "The rewrite has no `--provider` or `--project` yet, so the row " +
			"passes the target `github.com/a/b`. It reads only `GITHUB_TOKEN` or " +
			"`GH_TOKEN`, as one zerolog line: no `GH_ENTERPRISE_TOKEN`, no `gh auth token` " +
			"fallback and no `PLUMBER_DISABLE_GITHUB_API` hint.",
		"TestAnalyze/analyze-gitlab-no-token": "The row passes the target `gitlab.com/a/b` instead of " +
			"`--provider gitlab --project a/b --gitlab-url`. Same token, new error text.",
		"TestAnalyze/analyze-no-provider": "The rewrite needs a target: it doesn't read the git remote of " +
			"the current directory yet, so the error asks for one, on main's error line, as in " +
			"`TestRoot/unknown-command`.",
		"TestAnalyze/analyze-unknown-control": "The row passes the target `github.com/a/b` instead of " +
			"`--provider github --project a/b`. The only control rewritten so far is the valid one, listed on " +
			"the error line by its path in the provider's schema (`container.image_must_not_use_forbidden_tags`, " +
			"also the package of its policy) instead of the old camelCase key. The analyzer checks the " +
			"controls when it's built, with the target, so the error reaches main's error line, as in " +
			"`analyze-bad-target`.",
		"TestHelpFlag/help-flag-analyze": "The tracer's `analyze` (step 2 of project-structure.md): a remote " +
			"TARGET read through the provider's API (GraphQL on GitHub, REST on GitLab), with `--branch`, " +
			"`--controls` and `-o, --output` only. The help names both exit codes: 1 for findings, 2 for a " +
			"failed analysis. The other flags come with later steps.",
		"TestHelpFlag/help-flag":      "Same output as `plumber help`, with the same changes.",
		"TestHelpFlag/help-flag-help": "The global `-v, --verbose` flag is gone: `PLUMBER_LOG_LEVEL` replaces it.",
		"TestHelpFlag/help-flag-version": "New short text, the `--json` and `--short` flags, and no global " +
			"`-v, --verbose`.",
		"TestRoot/help": "New root description. Only the commands rewritten so far, `version` has its new " +
			"short text, and `-v, --verbose` is gone (`PLUMBER_LOG_LEVEL` replaces it). The root command runs " +
			"(it prints the help), so cobra adds `plumber [flags]`.",
		"TestRoot/unknown-command": "An error that ends the command line reaches main, which prints it as " +
			"golangci-lint's main does (`The command is terminated due to an error: …`), instead of cobra's " +
			"`Error:` line.",
		"TestRoot/unknown-flag": "Same error line change as `unknown-command`.",
		"TestRoot/version": "One line in golangci-lint's format instead of three. The v1 sandbox normalizes " +
			"the Go version to `<GO>`.",
		"TestRoot/version-flag-unsupported": "Still an unknown flag. v0 printed the whole usage on stderr; v1 " +
			"prints only main's error line (`SilenceUsage`).",
		"TestRoot/version-json":  "The build info as JSON (`--json`).",
		"TestRoot/version-short": "The version alone (`--short`).",
	}
}

// e2eNotes returns why each golden of test/v1/e2e differs from test/v0/e2e
// or is new, keyed by "<provider>/<Test>/<row>", with the same rule as notes.
func e2eNotes() map[string]string {
	const report = "The rewrite's report holds only `findings`: code, control, base severity, file, " +
		"line, job, image, tag and message. The old one also had the result of every skipped control, " +
		"the score, the attack paths, fingerprints and identities, and the analyzed configuration. " +
		"The old severity was `low` after the attack-path scoring; the rewrite gives the base severity " +
		"(`medium` for 102, `high` for 103). A control is named by its path in the provider's schema, " +
		"`container.image_must_not_use_forbidden_tags`, also the package of its policy, in `--controls` " +
		"and in each finding, instead of the old camelCase key `containerImageMustNotUseForbiddenTags`."
	const noConfig = " The rewrite has no `--config` yet (step 7), so the row runs the default " +
		"configuration: `containerImagesMustBePinnedByDigest` stays on and ISSUE-103 fires on the same " +
		"image. The row keeps its name until `--config` comes back."
	const gitlab = " The job is `build`, not `job build`, and the image is the reference as written " +
		"(`node:…`, not `docker.io/node:…`). The line is the `image:` line of `.gitlab-ci.yml` as the " +
		"repository has it; the old CLI gave the job's line in the configuration GitLab merged."
	return map[string]string{
		"github/TestGitHubIssue102/forbidden-tags-only": report + noConfig + " The job is `build`, the " +
			"workflow's job key, and the file says which workflow; the old CLI wrote `ci/build`.",
		"github/TestGitHubIssue103/default": report + " The job is `build`, the workflow's job key, and " +
			"the file says which workflow; the old CLI wrote `ci/build`.",
		"gitlab/TestGitLabIssue102/forbidden-tags-only": report + noConfig + gitlab,
		"gitlab/TestGitLabIssue103/default":             report + gitlab,
	}
}
