# Viper loads the configuration

The commands that read `.plumber.yaml`, `analyze` and `config validate`, load it the way golangci-lint loads
`.golangci.yml`. Each command builds an `env.Env` with `env.New()`. `Env.Load` finds the file. One Viper instance
reads it alone, so that `config.Check` names an unknown key of the file and never a flag. The instance of `Env` reads
it again, and `viper.Unmarshal` decodes it, with the flags and variables bound on it, on top of `config.Default()`.
`Load` returns the configuration and the path it read. `analyze` loads it in `PreRunE`.

`-c` names the file, `PLUMBER_CONFIG` names it when `-c` is absent, and otherwise `Env.Load` looks for
`.plumber.yaml` in the working directory, then in each parent up to the root. `--no-config` skips the file.

`PLUMBER_CONFIG` is read with `os.Getenv`. The Viper instance of `Env` has no `AutomaticEnv`. With it,
`PLUMBER_VERSION`, which the GitHub Action sets to a release of the CLI, replaced the file's `version`, and any
`PLUMBER_<KEY>` could change a setting. A variable counts only when a command binds it with `Env.BindEnv`. Each
`Load` reads the file again, or an empty one, so a second call doesn't keep the first file. `Env.InFile` answers
from the file alone, without the defaults, flags or variables.

A flag wins over its `PLUMBER_ANALYZE_*` variable, and the variable over the file. A flag bound with `Env.BindFlag`
counts only when it is set and not empty. Otherwise Viper would hand the default of an unset flag, `""`, to the
decoder when no other source has the key. A flag or variable replaces the whole key: `--min-score D` drops the
stages of a `min_score:` map in the file. An earlier version read the file with yaml.v3 and used Viper for the
variables only. It needed precedence written by hand in each command and a second decode for the flags.

The root shares no instance: a flag bound to one shared instance showed up in the help of every command.

This has consequences for anyone who changes it:

- The search accepts `.plumber.yaml` only. Viper's own search also takes `.plumber.json`, `.plumber.env` and
  other extensions, the JSON one first.
- A string-slice flag can't be bound (spf13/viper#1448). golangci-lint merges those by hand, and so does `analyze`
  for `--controls` and `--skip-controls`.
- The search can find a file in a parent directory, such as a repository's own `.plumber.yaml` when Plumber
  runs from a subdirectory. A unit test that reads no file changes to a temporary directory first.
- `AllSettings` drops empty sections, so the check for a v0 file asks `InConfig`, which still sees them.
