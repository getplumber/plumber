# Viper loads the configuration

The commands that read `.plumber.yaml`, `analyze` and `config validate`, load it the way golangci-lint loads
`.golangci.yml`. Each command builds an `env.Env` with `env.New()`. `Env.Load` finds the file, then a new Viper
instance reads it, `config.Check` checks it and `viper.Unmarshal` decodes it on top of `config.Default()`.
`Load` returns the configuration and the path it read. `analyze` loads it in `PreRunE`.

`-c` names the file, `PLUMBER_CONFIG` names it when `-c` is absent, and otherwise `Env.Load` looks for
`.plumber.yaml` in the working directory, then in each parent up to the root. `--no-config` skips the file.

The Viper instance of `Env` reads only `PLUMBER_CONFIG`. The instance that reads the file has no variables:
with `AutomaticEnv` on it, `PLUMBER_VERSION`, which the GitHub Action sets to a release of the CLI, replaced the
file's `version`. Each `Load` builds that instance anew, so a second call doesn't keep the first file.

Step 9 (monorepo#800) will let a flag win over its `PLUMBER_ANALYZE_*` variable, and the variable over the file,
through Viper: each `analyze:` key gets a flag bound with `BindPFlag` and a variable bound with `BindEnv` on the
instance that reads the file, with a key replacer that turns `analyze.min_points` into
`PLUMBER_ANALYZE_MIN_POINTS`. An earlier version read the file with yaml.v3 and used Viper for the variables
only. It needed precedence written by hand in each command and a second decode for the flags.

The root shares no instance: a flag bound to one shared instance showed up in the help of every command.

This has consequences for anyone who changes it:

- The search accepts `.plumber.yaml` only. Viper's own search also takes `.plumber.json`, `.plumber.env` and
  other extensions, the JSON one first.
- A string-slice flag can't be bound (spf13/viper#1448). golangci-lint merges those by hand, and so will step 9.
- The search can find a file in a parent directory, such as a repository's own `.plumber.yaml` when Plumber
  runs from a subdirectory. A unit test that reads no file changes to a temporary directory first.
- `AllSettings` drops empty sections, so the check for a v0 file asks `InConfig`, which still sees them.
