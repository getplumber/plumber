---
name: go-style
description: Use before writing, changing or reviewing Go in v1/, code or tests.
---

# Go style for v1

For people and agents.

Write Go as the reference CLIs do: helm wires commands, kubectl lays out packages, golangci-lint runs `analyze`. Copy
their shape before inventing one.

## Steps

1. Run the use-modern-go skill on each file you touch and apply its whole output, even where nearby code is older:
   `sh .agents/skills/use-modern-go/scripts/run-tool.sh list --file-path <file.go>` from the repository root.
2. Write the code under the rules below.
3. Write or update its `_test.go` next to it, under the test rules below.
4. From `v1/`, run `go test -cover ./...` and `make lint`. Done when every package you touched is at 80% or
   more and lint says `0 issues.`

## Precedence

When two sources disagree, the first wins:

1. [ADR 0001](../../../v1/docs/decisions/0001-no-comments-in-code.md): no comments, except one
   line per package, `// Package <name> …`, that says what it is for. A name says what
   a comment would; the ADR says where the rest goes.
2. use-modern-go.
3. The [Google Go Style Guide](https://google.github.io/styleguide/go/guide), its
   [Decisions](https://google.github.io/styleguide/go/decisions) and
   [Best Practices](https://google.github.io/styleguide/go/best-practices).
4. [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments).
5. [Effective Go](https://go.dev/doc/effective_go).
6. The [Uber Go Style Guide](https://github.com/uber-go/guide/blob/master/style.md).

## Code

- Name each pattern you use after [refactoring.guru](https://refactoring.guru/design-patterns/go), and use the ones
  the code already has before adding one:
  - Strategy: one interface, interchangeable implementations chosen once, such as where a run reads its files from.
  - Factory: one function builds the right implementation from the flags; a map from a key to a constructor
    replaces a `switch` wherever one fits.
  - Registry: one place builds every analyzer from the configuration.
  - Builder: a request that merges what several checks read, such as a GraphQL query.
- An interface lives with the package that consumes it, and holds only the methods that package calls.
- A struct field is the test seam, never a package variable. No package-level state, no `init`.
- Which package may import what, and what goes in Go or in a policy, is in
  [architecture.md](../../../v1/docs/architecture.md#rules-for-the-code).

## Names

- A reader understands a call without opening the function. `New`, `String`, `Run` and `Close` are clear enough.
- The wider the scope of a name, the more it says: `i` in a loop of three lines, `maxNestedImports` in a package.
- A name doesn't repeat its package, its receiver or its parameters: `score.Of(findings)`, not `score.ScoreOfFindings`.
- No `Get` prefix. A function that sends a request says so with a verb, such as `fetch` or `read`.

## Tests

- One test per function, `TestFunc` or `TestTypeMethod`, table-driven even with one row: `tests := []struct{name …}`,
  `for _, tt := range tests`, `t.Run(tt.name, …)` with `t.Parallel()`.
- Expected values go in a local `type want struct{…}`, the row field is `want want`, and an error is
  `error assert.ErrorAssertionFunc` called as `tt.want.error(t, err)`. Values use `assert`, setup uses `require`.
- A value that holds a func is compared through what it describes, such as its names, never with `assert.Equal`
  on the value itself.
- Fake our own interfaces, never a standard-library or third-party failure.
