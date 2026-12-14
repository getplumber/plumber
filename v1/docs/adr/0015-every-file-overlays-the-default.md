# Every file overlays the built-in default

A `.plumber.yaml` is always read on top of `config.Default()`, the way a Helm values file is read on top
of the chart's `values.yaml`. A key the file sets replaces the default one, maps merge key by key, and a
list replaces the default list. A key the file leaves out keeps its default, so a control the file doesn't
mention stays on.

The old CLI had two modes. With `extends: plumber:default` the file was an overlay; without it, the file was
the whole configuration and a control it left out didn't run. A user who forgot the line lost every check
they hadn't written down, and a short file meant something else depending on one key.

v1 keeps the overlay mode only, so `extends` has nothing left to choose and is gone: it is an unknown key,
which is an error. `config migrate` removes it from a v0 file.

`include_plumber_defaults` applies to every file: it adds the built-in allowlist of a check to the one the
file sets.
