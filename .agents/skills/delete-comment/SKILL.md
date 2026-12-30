---
name: delete-comment
description: Use when asked to delete, clean up or audit code comments in v1/, when `make -C v1 lint` reports "no comments in v1/ code" or Regal's no-comments, after a merge that brought comments in, or to shorten the comment ratchet list in v1/.golangci.yml.
---

# Delete comments

Code under `v1/` has no comments, except the `// Package <name> …` line of each Go package ([ADR 0001](../../../v1/docs/decisions/0001-no-comments-in-code.md)). Before a
comment goes, what it says that the code doesn't has to land somewhere else.

The argument is the scope: a path, or all of `v1/` without one. The bans cover Go and Rego. Run the
commands from `v1/`.

## 1. List them

```sh
golangci-lint run -c .golangci.yml ./... | grep 'ruleguard: no comments'
regal lint --rules lint/regal internal/policy/policies
```

Files named under "The comment ratchet" in `.golangci.yml` don't show up. Remove the entries in scope
first.

## 2. Put each comment in one category

Check what the comment claims against the code before you classify it.

| Category | The comment | Action |
|---|---|---|
| Tautology | says what the name, the signature or a test row already says | Delete it |
| Stale | says something the code no longer does | Delete it. Mention it in the report when the code may be the wrong side |
| Excuse | admits a hack, a workaround or unfinished work | Delete it and file an issue |
| Decision record | gives a reason the code can't show | Move the reason to an ADR, then delete it |
| Key description | says what a `.plumber.yaml` key means | Move it to `docs/config-reference.md`, then delete it |

A comment is one block of consecutive lines. When its parts are in two categories, take both actions and
count it under the first one that isn't a tautology.

When a doc already says it, cite that doc in the report instead of moving the text.

- Issues: search `getplumber/monorepo` and `getplumber/plumber` first, and the rewrite order in
  `docs/project-structure.md`, whose steps have issues. When one already covers it, cite it. A bug of
  the old CLI goes to `getplumber/plumber`, and the rest to `getplumber/monorepo` (AGENTS.md, rule 9).
  Say in the issue when a claim, such as how a provider behaves, comes only from the comment.
- ADRs: read `docs/decisions/` and add to the ADR on that subject when there is one. Otherwise take the next
  number. One ADR covers a decision, so several comments often share one.

Keep the directives ADR 0001 lists, with the reason next to them. For a `# regal ignore:`, that is the
comment lines right above it.

## 3. Delete

Delete the comments, run `gofmt -w` on the Go files, and change no code. When the code is unclear without it, such as a `case` left
empty, rewrite that spot as a separate edit and name it in the report.

## 4. Check

```sh
git diff -U0 -- '*.go' '*.rego' | grep '^[-+]' | grep -vE '^(---|\+\+\+)|^-\s*(//|#)'
git diff --numstat -- '*.go' '*.rego' | awk '{a+=$1; d+=$2} END {print d-a, "lines shed"}'
make lint test-rego test-integration && go test ./...
```

The first command shows every line that isn't a deleted whole-line comment. Apart from the
rewrites of step 3, each `+` line must be its `-` line without the trailing comment, or with gofmt's
new alignment. Add no ratchet entry to make lint
pass.

## 5. Report

- The number of comments per category and the lines shed.
- Each issue and ADR, with the comment it comes from.
- Each spot where you changed code, and each stale comment that may point to a bug.

Leave the changes uncommitted unless you were asked to commit.
