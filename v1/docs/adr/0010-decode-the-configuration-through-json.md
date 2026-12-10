# Decode the configuration through JSON

`config.Decode` encodes the settings to JSON and decodes that into the Go types. Viper's `Unmarshal`
ignores the `json` tags and the `UnmarshalJSON` methods, so the keys and the union types (`max` or a
number, a letter or one per stage) would each need a second definition.

This has consequences for anyone who changes it:

- encoding/json decodes a list into the elements already there and keeps their other fields, so
  `capabilities` is cleared first. A list in the file replaces the default one.
- Null values and empty sections are removed before decoding. Viper drops them too, so a file reads
  the same with or without it.
- Strings are never converted. A value from an environment variable needs its type before the call.
- An unknown key is an error, and after an error the configuration may be partly filled.
