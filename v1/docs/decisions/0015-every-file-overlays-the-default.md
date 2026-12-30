# Every file overlays the built-in default

A `.plumber.yaml` is always read on top of `config.Default()`, the way a Helm values file is read on top of the chart's
`values.yaml`. A key the file sets replaces the default one, maps merge key by key, and a list replaces the default
list. A key the file leaves out keeps its default, so a control the file doesn't mention stays on. One key is an
exception: a file with a `mise` block must say `enabled` there
([ADR 0011](0011-what-the-built-in-default-leaves-out.md)).

The old CLI had two modes. With `extends: plumber:default` the file was an overlay; without it, the file was
the whole configuration and a control it left out didn't run. A user who forgot the line lost every check
they hadn't written down, and a short file meant something else depending on one key.

v1 keeps the overlay mode only, so `extends` has nothing left to choose and is gone: it is an unknown key,
which is an error. `config migrate` removes it from a v0 file.

A list the file sets is the whole list, allowlists included, so the file says everything a run trusts and
nothing is added behind it. v0's `includePlumberDefaults`, which added the built-in allowlist to the file's, is
gone. `config diff` shows how a list differs from the built-in one. Where v0 joined the two lists, `config migrate`
writes both into the migrated file.
