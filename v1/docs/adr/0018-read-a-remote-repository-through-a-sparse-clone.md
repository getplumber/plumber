# Read a remote repository through a sparse clone

A remote run reads its files from a sparse partial clone that the `git` binary makes in a temporary directory. The
provider's API resolves the ref to a commit ([ADR 0004](0004-read-a-branch-at-one-commit.md)). Then `internal/git`
runs `init`, `fetch --depth 1 --filter=blob:none` of that commit, `sparse-checkout set --no-cone` with the paths of the
run's analyzers, and `checkout`. Git fetches the commit and its trees, and the blobs of those paths only. The
analyzers read the checkout through an `os.Root`, the same `fs.FS` as an offline run, and the directory is removed
when the run ends.

The first version read the files through the API: one GraphQL query on GitHub, one REST call per file on GitLab. The
mise analyzer needs file names that only a listing of the tree gives, such as `mise.*.toml`, and each new analyzer
would have needed its own reads on each provider. With a clone, an analyzer names its paths and reads files, and the
same code runs remote and offline.

Measured on 2026-12-16 (monorepo#999):

| Repository | Files | Listing the tree through the API | Partial clone | Whole run |
|---|---|---|---|---|
| gitlab-org/cli | 2,118 | 28 s | 1.8 s | 4.1 s |
| gitlab-org/gitlab | 123,468 | about 1h50, estimated | 4.3 s | 14.7 s |
| nodejs/node | 57,502 | | 2.3 s | 4.3 s |

GitLab lists at most 100 tree entries per page, in GraphQL as in REST. go-git was dropped twice: v5 has no filter
(ADR 0004), and v6 can't fetch the blobs of a partial clone on demand. On gitlab-org/gitlab, v6 took 36 to 78 seconds
and 579 MB, and it would have bumped `golang.org/x/net`.

The token goes to git as an `http.extraHeader` through `GIT_CONFIG_COUNT`, so it is in neither the URL nor the
arguments, and an error redacts any credential in git's messages. Each git command runs with
`GIT_TERMINAL_PROMPT=0`, `LC_ALL=C`, `safe.directory` set for the directory it reads, and without the `GIT_DIR`
variables of the shell, so a run inside a hook or another clone reads the right repository. The clone also ignores
the global and system git configuration, where a `url.<base>.insteadOf` would send the https URL to SSH without the
token, and a credential helper or a second `http.extraHeader` would add credentials of its own.

This has costs:

- A remote run needs `git` on the `PATH`. The Docker image already has it. Without git, the run exits 2 and says so.
- The server must accept a fetch by commit and the `blob:none` filter. GitHub and GitLab do.
- A run writes the clone to the temporary directory, and fetches every tree of the commit, which grows with the
  number of directories.
