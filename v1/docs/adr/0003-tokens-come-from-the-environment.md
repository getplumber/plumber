# Tokens come from the environment only

Plumber reads its token from `GITHUB_TOKEN`, then `GH_TOKEN`, for github.com, and from `GITLAB_TOKEN`
for any GitLab instance. go-gh would look a token up in gh's own configuration when it gets none, so
the GitHub client always passes one explicitly and fails before the first request when the environment
has none. It also sets `LogIgnoreEnv`, so that `GH_DEBUG` can't print the requests.

The other variables are `PLUMBER_<KEY>`, read through the global viper. Viper is not safe for
concurrent writes, so `setupEnv` configures it once, before any command runs, and everything else only
reads it. Tests that write to it, or to the environment, don't run in parallel.
