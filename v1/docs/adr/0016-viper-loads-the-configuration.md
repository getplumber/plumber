# Viper loads the configuration

The commands that read `.plumber.yaml`, `analyze` and `config validate`, load it the way golangci-lint loads
`.golangci.yml`. Each command builds an `env.Env` with `env.New()`, which holds its own Viper instance.
`Env.Load` finds the file, reads it, checks it, decodes it on top of `config.Default()` and returns its path.
`analyze` loads it in `PreRunE`.

`-c` names the file, `PLUMBER_CONFIG` names it when `-c` is absent, and otherwise Viper looks for
`.plumber.yaml` in the working directory, then in each parent up to the root. `--no-config` skips the file.

Viper merges the file, the variables and the flags into one set of keys, so the precedence of step 9 comes from
Viper: each `analyze:` key gets a flag bound with `BindPFlag` and a variable bound with `BindEnv`, and the flag
wins over the variable, which wins over the file. An earlier version read the file with yaml.v3 and used Viper
for the variables only. It needed precedence written by hand in each command and a second decode for the flags.

The root shares no instance: a flag bound to one shared instance showed up in the help of every command.

This has consequences for anyone who changes it:

- `AllSettings` and `Unmarshal` skip a variable that `AutomaticEnv` reads, until its key is bound with
  `BindEnv` or appears in the file.
- A string-slice flag can't be bound (spf13/viper#1448). golangci-lint merges those by hand, and so will step 9.
- The search can find a file in a parent directory, such as a repository's own `.plumber.yaml` when Plumber
  runs from a subdirectory. A unit test that reads no file changes to a temporary directory first.
- `AllSettings` drops empty sections, so the check for a v0 file asks `InConfig`, which still sees them.
