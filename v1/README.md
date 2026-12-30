# v1: CLI refactoring

The next major version of the Plumber CLI, rewritten from scratch
([CLI Refactoring board](https://github.com/orgs/getplumber/projects/1/views/18)). `test/` holds the black-box suites
that compare it with the current CLI.

- Branch from `release/v1` and open your PR against `release/v1`.
- Run `make -C v1 test-integration` before pushing. It needs no token and no network.
- If you change an output on purpose, [refresh its golden file](test/README.md#refreshing-the-goldens-of-v1) and explain
  the diff in the PR.
- Start AI coding agents from `v1/`, so they load its instructions before they create a branch.

The rules and the map of the documentation are in [AGENTS.md](AGENTS.md).
