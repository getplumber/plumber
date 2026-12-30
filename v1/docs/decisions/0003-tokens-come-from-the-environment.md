# Tokens come from the environment only

Plumber reads its tokens from environment variables only, and
[analyze-flow.md](../analyze-flow.md#inputs-configuration-and-preflight) lists them. go-gh would look a token up in
gh's own configuration when it gets none, so the GitHub client always passes one explicitly, and takes it off each
request when the environment has none. It also sets `LogIgnoreEnv`, so that `GH_DEBUG` can't print the requests.
Without a token, a run goes on for the public repositories of github.com and of any GitLab. GitHub Enterprise Server
needs one, because v1 reads what is public on github.com only.

No other variable is a setting. Plumber also reads what the CI sets: offline, these variables give the repository, its
host, its registry and its default branch, and `GITHUB_ACTIONS` and `GITLAB_CI` turn colors on. `NO_COLOR` turns them
off. Every setting is a flag or a key of `.plumber.yaml`, so that the command line shows what a CI job sets: a
`PLUMBER_*` variable exported in a job would change a run with nothing to show for it. `PLUMBER_LOG_LEVEL`,
`PLUMBER_CONFIG`, `PLUMBER_ANALYZE_REF` and `PLUMBER_ANALYZE_MIN_SCORE` became `--log-level`, `-c`, `--ref` and
`--min-score`, and a leftover one is ignored. A token stays a variable: as a flag it would show up in `ps`, in shell
history and in CI logs that print the command, and it can't change a run without anyone noticing, since a remote run
without one warns and lists what it can't read. Tests that write to the environment don't run in parallel.
