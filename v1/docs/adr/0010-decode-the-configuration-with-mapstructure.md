# Decode the configuration with mapstructure

`viper.Unmarshal` decodes the settings into the Go types with mapstructure, and `config.DecoderConfig` sets it
up so that each key and each type has one definition. mapstructure reads the `json` tags and inlines embedded
structs. The union types (`max` or a number, a letter or one per stage) keep their `UnmarshalJSON` methods:
their `UnmarshalMapstructure` turns the value into JSON and passes it on.

mapstructure decodes a list into the elements already there and keeps their other fields. A hook empties
the list first, so a list in the file replaces the default one.

This has consequences for anyone who changes it:

- Viper lowercases every key, so `GitHub` reads as `github`. Viper v1 has no case-sensitive mode.
- Viper drops null values and empty sections, so a file reads the same with or without them. A key with an
  empty value is never checked, even an unknown one.
- The decode is strictly typed, as `encoding/json` was: `"true"`, `""` and `0` are not booleans, and `a,b` is
  not a list. Viper's default decoder is weakly typed, so `enabled: ""` would turn a control off without an
  error. A variable is a string, so step 9 converts each one to its key's type.
- An unknown key is an error. `config.Check` reports it first, with the right spelling or the closest key, and
  mapstructure reports any key the check misses.
