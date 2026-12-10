# No comments in code

Go and Rego files under `v1/` have no comments, doc comments included. Most of the ones we had
repeated the name below them, some had gone stale, and a few excused a shortcut that nobody then
fixed. What a comment used to carry now has a place where it gets reviewed and kept up to date:

| What you want to say | Where it goes |
|---|---|
| What the code does | A better name, a smaller function or a test row |
| Why it does it that way | An ADR in this directory |
| This is a workaround, or it is not finished | An issue |
| What a key of `.plumber.yaml` means | [config-reference.md](../config-reference.md) |

Some comments are instructions to a tool, and stay: `//go:` directives, `//nolint:<linter>` with its
reason, `# METADATA` annotations, which Regal's `missing-metadata` rule requires, and a
`# regal ignore:<rule>` with its reason.

`make -C v1 lint` enforces this. The Go rule is `lint/comments.go`, run by gocritic's ruleguard, and
the Rego rule is `lint/regal/no_comments.rego`, run by Regal. YAML files and the Makefile are not
covered.

## Consequences

- pkg.go.dev and editors show no text for the exported names of `pkg/`, which the platform
  imports. Its maintainers read the signatures, the tests and these documents.
- The docs bundle can't take the descriptions of the configuration keys from doc comments with
  `go/doc`. It ships `docs/config-reference.md`.
- This departs from the Google Go Style Guide, which asks for a doc comment on every exported
  name. The linters that require one are off in `.golangci.yml`.
