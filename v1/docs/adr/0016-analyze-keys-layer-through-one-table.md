# The analyze keys layer through one table

`analyze` reads its keys from three places: the file, a `PLUMBER_ANALYZE_*` variable and a flag. A flag wins
over its variable, the variable wins over the file, and the file wins over the built-in default.

Viper could layer them, but each key would still need code that turns a variable's string into its type:
`Decode` never converts strings ([ADR 0010](0010-decode-the-configuration-through-json.md)), and `min_score` is a
letter or an object. Viper also lowercases keys and drops empty maps, which once hid a v0 file, and a flag bound
to the instance the root shares showed up in the help of every command.

So Viper reads only the variables, and `pkg/config` has one table of the `analyze` keys, each with its path and
how to parse a string for it. The variable name comes from the path (`analyze.min_points` is
`PLUMBER_ANALYZE_MIN_POINTS`), and `internal/cli/analyze` adds one flag per row. `internal/env` builds a map in
the file's shape from the flags the user set and the variables that are set, then `Decode` reads it after the
file, into the same `Config`. A JSON decode only touches the keys it is given, so the second pass sits on top of
the first.

This has consequences for anyone who changes it:

- A new `analyze` key needs its row, or it has no flag and no variable.
- The map is checked and decoded like a file: an unknown key or a value of the wrong type is an error.
- The step that builds the map knows where each value came from, so a view of the effective configuration can
  show it.
