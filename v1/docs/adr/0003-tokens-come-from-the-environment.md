# Tokens come from the environment only

Plumber reads its token from `GITHUB_TOKEN`, then `GH_TOKEN`, for github.com, and from `GITLAB_TOKEN`
for any GitLab instance. go-gh would look a token up in gh's own configuration when it gets none, so
the GitHub client always passes one explicitly and fails before the first request when the environment
has none. It also sets `LogIgnoreEnv`, so that `GH_DEBUG` can't print the requests.

The other variables are `PLUMBER_CONFIG`, `PLUMBER_LOG_LEVEL` and the `PLUMBER_ANALYZE_*` ones of
`analyze`. `PLUMBER_CONFIG`, `PLUMBER_LOG_LEVEL`, `PLUMBER_ANALYZE_REF` and `PLUMBER_ANALYZE_PROVIDER` are
read with `os.Getenv`. `PLUMBER_ANALYZE_MIN_SCORE` and `PLUMBER_ANALYZE_RESOLVE_DEPTH` are read with
`os.Getenv` too, to check them first so that an error names the variable, and are then bound to the Viper
instance of the command, which merges them with the file
([ADR 0016](0016-viper-loads-the-configuration.md)). No global Viper reads the environment.
Tests that write to the environment don't run in parallel.
