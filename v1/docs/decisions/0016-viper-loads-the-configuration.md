# Viper loads the configuration

`analyze`, `config validate` and `config diff` load `.plumber.yaml` the way golangci-lint loads `.golangci.yml`.
`config migrate` only finds the file with `Loader.Find`, since a v0 file doesn't load. Each command builds a
`loader.Loader` with `loader.New()`. `Loader.Load` finds the file. One Viper instance reads it alone, so that
`config.ValidateFile` names an unknown key of the file and never a flag. The instance of `Loader` reads it again, and
`viper.Unmarshal` decodes it, with the flags bound on it, on top of `config.Default()`. `Config.Validate` then checks
the values that a type can't, such as a pattern or a quota. `Load` returns the configuration and the path it read.
`analyze` loads it in `PreRunE`.

The Viper instance of `Loader` reads no variable: it has no `AutomaticEnv` and binds none
([ADR 0003](0003-tokens-come-from-the-environment.md)). With `AutomaticEnv`, `PLUMBER_VERSION`, which the GitHub
Action sets to a release of the CLI, replaced the file's `version`, and any `PLUMBER_<KEY>` could change a setting.
Each `Load` reads the file again, or an empty one, so a second call doesn't keep the first file. `Loader.InFile` answers
from the file alone, without the defaults or flags.

A flag wins over the file. A flag bound with `Loader.BindFlag` counts only when it is set and not empty. Otherwise Viper
would hand the default of an unset flag, `""`, to the decoder when no other source has the key. A flag replaces the
whole key: `--min-score 60` replaces the file's `min_score`. An earlier version read the file with
yaml.v3 and used Viper for the variables only. It needed precedence written by hand in each command and a second
decode for the flags.

The root shares no instance: a flag bound to one shared instance showed up in the help of every command.

This has consequences for anyone who changes it:

- The search accepts `.plumber.yaml` only. Viper's own search also takes `.plumber.json`, `.plumber.env` and other
  extensions, the JSON one first.
- A string-slice flag can't be bound (spf13/viper#1448). golangci-lint merges those by hand. `--controls` and
  `--skip-controls` have no key in the file, so `analyze` reads them as plain flags.
- The search can find a file in a parent directory, such as a repository's own `.plumber.yaml` when Plumber runs from a
  subdirectory. A unit test that reads no file changes to a temporary directory first.
- `AllSettings` drops empty sections, so the check for a v0 file asks `InConfig`, which still sees them.
