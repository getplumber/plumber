# The policy engine gets its own list of controls

Status: approved (2026-12-08). Branch `feature/822-tracer-forbidden-tags-both-providers`,
uncommitted. Changes part of `2026-12-07-policy-engine-design.md`.

## Why

Picking the controls for `--controls` was too complicated. `control.Select` marshaled the typed
schema to JSON, decoded it as `map[group]map[control]RawMessage`, deleted the controls nobody
asked for, and used generics to decode the rest back into the struct. The schema was also the
input of the policy engine (`plumber.rego` walked `input.github.<group>.<control>`), so any change
to the schema for `.plumber.yaml` (camelCase keys, an `enabled` flag, `extends`) would have
reached the Rego.

The schema stays. It is the model `.plumber.yaml` will fill. The engine gets a model of its own,
the way an API keeps its own model so that internal changes don't break it.

## Goals and non-goals

- Selecting the controls is a slice filter that reads in a few lines.
- The schema and the Rego entrypoint no longer depend on each other's shape.
- No change to the CLI, the error text, the finding `control` values or any golden.
- Not covered here: `.plumber.yaml`, `--skip-controls`, new controls.

## Approaches

- The engine gets its own model (picked): A flat `[]policy.Control{Path, Config}`, a
  hand-written mapper per provider, and `--controls` as a slice filter. It costs one mapper line
  per new control, and a test catches a missing one.
- The schema stays the input and a registry table of `{path, copy func}` selects from it. That
  brings back the table the earlier spec dropped, and the schema stays tied to the Rego.
- The schema stays the input and reflect zeroes the fields nobody asked for. It needs less code
  per control but is harder to read than the JSON round trip it replaces.

## Design

- `internal/policy/control.go`: `Control{Path, Config}`. `Add[T](controls, path, *T)` keeps a
  control with a nil config in the list as turned off, with a nil `Config`. `Select(all, names)`
  checks the names against every control, so a turned-off one is still a valid name. It returns
  the controls that are turned on: all of them when `names` is empty, and otherwise the named
  ones, in the order of `all`. An unknown name gives the same error as before, and a name of a
  turned-off control is an error too: `controls turned off in the configuration: <names>`.
- `internal/provider/<provider>/controls.go`: `controls(*schema<provider>.<Provider>)
  []policy.Control`, one `policy.Add` line per control. Its test checks that the list covers every
  control of `Default()` at its JSON path (it uses JSON in the test only) and that each path has a
  `policy.rego`.
- The analyzers call `policy.Select(controls(Default()), names)` and
  `policy.Eval(ctx, policy.Input{Document, Controls})`. `Document` is an interface whose
  `Provider()` returns `github` or `gitlab`. `Eval` refuses an input with no document or no
  control, and hands OPA a plain struct, `{provider, document, controls}`, which OPA encodes as
  JSON itself. `schema.Plumber` stays for the config file.
- `plumber.rego` keeps one rule per provider, guarded by `input.provider`. It loops over
  `input.controls`, splits `path` into group and name, and calls `data.<provider>[group][name].deny`
  with `input` set to the document plus the control's `config`. The control policies don't
  change.
- `internal/provider/control` is deleted.

## Calls made without asking

- `Control`, `Add` and `Select` live in `internal/policy`, since the engine owns its input model.
  `Add` is exported so that both providers can use it.
- `plumber.rego` keeps one rule per provider, because of the recursion limit.
- Naming a turned-off control in `--controls` is an error, not a silent skip.
