# Contributing to Plumber

Thank you for helping. This page takes you from a clone to a pull request. Everyone here follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- For a bug or an idea, [search the issues](https://github.com/getplumber/plumber/issues) and open one if there is none.
  A bug report has the output of `plumber version`, the command you ran, what you expected, and the output with
  `--log-level debug`.
- For a security problem, don't open an issue: follow [SECURITY.md](../SECURITY.md).
- For a change bigger than a small fix, wait until a maintainer accepts the issue. We may not want the change, and your
  work would be lost.
- If you use an AI tool, read the [AI policy](../AI_POLICY.md) first. You must say that you used one, and the pull
  request must be for an accepted issue.

## Set up

You need Git, Make and the Go version that [go.mod](../go.mod) names. On Linux, you also need a C compiler such as gcc,
for the race detector. Fork the repository, then:

```sh
git clone https://github.com/<you>/plumber.git && cd plumber
git remote add upstream https://github.com/getplumber/plumber.git
git fetch upstream && git switch -c my-change upstream/release/v1
make -C v1 test
```

The new version of Plumber is in `v1/`, on the `release/v1` branch. To try it, build it and run it in any repository that
has a GitHub or GitLab CI:

```sh
go build -o /tmp/plumber ./v1/cmd/plumber
cd <a repository> && /tmp/plumber analyze --offline
```

Don't run it in this repository: the `.plumber.yaml` here is for the old version, and the new one refuses it.

To change a policy or run the linters, also install [golangci-lint](https://golangci-lint.run/docs/welcome/install/),
[opa](https://www.openpolicyagent.org/docs/#running-opa) and [regal](https://github.com/open-policy-agent/regal). With
Homebrew, that is `brew install golangci-lint opa regal`. The [Makefile](Makefile) names the versions the CI uses, and
`make -C v1 lint` warns when yours differ.

## Make your change

| You want to | Read |
|---|---|
| Know where things are and how a run works | [Architecture](docs/architecture.md) |
| Add a check | [Add a check](docs/add-a-check.md), with a full example |
| Know what a word means | [Glossary](docs/glossary.md) |
| Write Go the way this code does | [Go style](../.agents/skills/go-style/SKILL.md) |
| Add or change a test | [The test suites](test/README.md) |
| Know why something is the way it is | [Decision records](docs/decisions/) |

- Change files in `v1/` only. The code outside it is the old version. You can add a dependency to `go.mod` and `go.sum`,
  but not change the version of one that is there: the CI refuses it.
- Go and Rego files have no comments. The exceptions are one line per Go package, the `# METADATA` blocks of the
  policies, and instructions to a tool, such as `//nolint` with its reason.
  [ADR 0001](docs/decisions/0001-no-comments-in-code.md) says where an explanation goes instead.
- Each Go file with logic has its `_test.go` next to it, and each package has at least 80% coverage
  (`go test -cover ./...` from `v1/`). Files that only hold types or texts need no test of their own. The policies are
  at 100%.
- A changed command, flag, output or exit code comes with its row in the test suite.

## Test it

None of these needs a token. Once Go has downloaded the modules, none needs the network:

```sh
make -C v1 test                  # the unit tests, with the race detector
make -C v1 test-integration-v1   # runs the plumber binary and compares its output with the golden files
make -C v1 test-rego             # the tests of the policies
make -C v1 lint                  # must say "0 issues."
```

When you change an output on purpose, [refresh its golden file](test/README.md#refreshing-the-goldens-of-v1) and read the
diff before you commit it.

Other tests run against real repositories and need tokens. You don't have to run them. For a new issue code, put an example
of a CI file that raises it in the pull request: a maintainer turns it into a test repository.

## Open the pull request

- Open it against `release/v1`, and keep "Allow edits from maintainers" on.
- One pull request makes one change and links its issue.
- The title is a [conventional commit](https://www.conventionalcommits.org/), such as `feat(v1): check the timeout of jobs`.
  Its type is `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `chore` or `ci`, with a `!` for a breaking change.
- Say what you tested. If a golden file changed, say why.

A maintainer reviews it, usually within a few days. One approval and a green CI are needed, and we squash the commits when
we merge.

## Ask for help

Ask in the issue, or on [Discord](https://discord.gg/932xkSU24f).
