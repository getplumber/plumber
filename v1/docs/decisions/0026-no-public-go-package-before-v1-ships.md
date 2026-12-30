# No public Go package before v1 ships

Every package of v1 is in `internal/`, so nothing outside the module can import one. `v1.0.0` has no Go API.

The first plan had a small `pkg/`, because `platform/backend` imports the old packages. But the platform moves to v1
only after the release, so nobody would use `pkg/` until then, and each of its names would already be a promise: once
a package is public, a change to it breaks whoever imports it. Making a package public later breaks nobody.

## Consequences

- The packages and their names can change with no notice.
- The platform stays on the packages of the old CLI, at a fixed version, until monorepo#939. That issue chooses what
  becomes public, from what the platform uses at that time.
- A tool that wants the findings reads the JSON report.
