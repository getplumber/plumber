# Tokens come from the environment only

Plumber reads its tokens from environment variables only, and
[analyze-flow.md](../analyze-flow.md#inputs-configuration-and-preflight) lists them. go-gh would look a token up in
gh's own configuration when it gets none, so the GitHub client always passes one explicitly and fails before the
first request when the environment has none. It also sets `LogIgnoreEnv`, so that `GH_DEBUG` can't print the
requests.

No global Viper reads the environment. A variable counts only when a command reads it with `os.Getenv` or binds it
([ADR 0016](0016-viper-loads-the-configuration.md)). `PLUMBER_ANALYZE_MIN_SCORE` is read with `os.Getenv` first, so
that an error names the variable, and is then bound. Tests that write to the environment don't run in parallel.
