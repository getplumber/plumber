@AGENTS.md

## Claude Code notes

- After each modification, run the simplify skill, then the code-review skill, and fix what they find before you
  present the change. Review the fixes too, and stop when a review finds nothing left to fix.
- Before claiming a change is done, run `make test-integration` from `v1/` and paste the result.
- Before opening a PR, run `make lint` from `v1/` and paste the result. It must say `0 issues.`
- If a change seems to need a path that rule 2 forbids, stop and ask.
- Never edit a golden file to make a red suite green without reading its diff and saying in the
  PR why each change is expected.
