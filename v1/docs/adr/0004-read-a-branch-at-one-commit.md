# Read a branch at one commit

A run resolves the branch to a commit and reads every file at that commit.

A branch is never confused with a tag of the same name. GitHub resolves a bare name the way
`git rev-parse` does, where the tag wins, so the query asks for `refs/heads/<branch>`. On GitLab the
branches API knows only branches.

GitHub returns the commit and all the workflow files in one GraphQL query, and truncates the text of
a large blob. Only those blobs are read again, through REST, and only when they are workflow files: a
large file that isn't one costs no request.

Each request gives up after 60 seconds, body included, so a provider that stalls ends the run with an
error. [project-structure.md](../project-structure.md#repository-access) has the measurements that
ruled out cloning.
