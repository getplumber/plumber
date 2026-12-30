# The golden suites run the binary

The `local` and `e2e` suites in `test/` build plumber, run it as a user would and compare the result with a golden file.
[test/README.md](../../test/README.md) says how to work with them. These choices look odd in the code:

- The binary is built with `-buildvcs=false`, which keeps its version at `dev`. Outputs stay stable, and the old CLI
  skips its update check on dev builds.
- A key missing from a golden file is an error, so a forgotten `exit` can't pass for 0.
- The local rows have no token, and every proxy points at a closed port, so a row that tries the network fails.
  `GH_CONFIG_DIR` points at an empty directory, or `gh auth token` would supply a token. The e2e rows keep the user's
  proxy and CA variables, because their network is open.
- The sandbox resolves its temporary directory first. macOS returns a symlink, and plumber prints the real path, which
  `normalize` has to recognize.
- The e2e rows compare the JSON report and ignore the terminal output, which shows some findings only as attack paths,
  with no code. `plumberConfig`, which only the old CLI's report has, is dropped, since it is the same in every row.
- The e2e rows run one at a time, because gitlab.com answers 429 as soon as two analyses overlap. A throttled run is
  repeated up to 3 times, a minute apart. A run that wrote its report and exited 0 or 1 is never repeated, and GitHub's
  hourly limit fails at once, because a minute wouldn't help.
- The retry loop watches the test deadline itself: `go test -timeout` panics and doesn't cancel `t.Context()`.
- When a provider's token is missing, the first test fails and the others are skipped, so it shows as one failure.
