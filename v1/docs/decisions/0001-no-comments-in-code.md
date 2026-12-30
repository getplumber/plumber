# No comments in code

Go and Rego files under `v1/` have no comments, doc comments included, with one exception: each Go package has a
one-line comment that says what it is for. `main`, `lint` and the packages that hold only tests don't need one. Most
comments repeat the name below them, some go stale, and a few excuse a shortcut that nobody then fixes. What a comment
would carry has a place where it gets reviewed and kept up to date:

| What you want to say | Where it goes |
|---|---|
| What the code does | A better name, a smaller function or a test row |
| Why it does it that way | An ADR in this directory |
| This is a workaround, or it is not finished | An issue |
| What a key of `.plumber.yaml` means | [config-reference.md](../config-reference.md) |

Some comments are instructions to a tool, and stay: `//go:` directives, `//nolint:<linter>` with its
reason, `# METADATA` annotations, which Regal's `missing-metadata` rule requires, and a
`# regal ignore:<rule>` with its reason.

The comment of a package starts with `// Package <name>` and sits above the package clause, in the file named after the
package or else in its first one. A new contributor looks for the right package before anything else, `go doc` and editors
show this line, and it rarely goes stale, because it says what the package is for and not how it works.

`make -C v1 lint` enforces this, and fails on any other package without its comment (staticcheck's `ST1000`). The Go
rule is `lint/comments.go`, run by gocritic's ruleguard, and the Rego rule is `lint/regal/no_comments.rego`, run by
Regal. YAML files and the Makefile are not covered.

## Consequences

- Editors show no text for exported names, only for packages. A reader has the signatures, the tests and these documents.
- This departs from the Google Go Style Guide, which asks for a doc comment on every exported
  name. The linters that require one are off in `.golangci.yml`.
