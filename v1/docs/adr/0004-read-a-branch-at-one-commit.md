# Read a branch at one commit

A run resolves the branch to a commit and reads every file at that commit.

A branch is never confused with a tag of the same name. GitHub resolves a bare name the way
`git rev-parse` does, where the tag wins, so the query asks for `refs/heads/<branch>`. On GitLab the
branches API knows only branches.

GitHub returns the commit and all the workflow files in one GraphQL query, and truncates the text of
a large blob. Only those blobs are read again, through REST, and only when they are workflow files: a
large file that isn't one costs no request.

Each request gives up after 60 seconds, body included, so a provider that stalls ends the run with an
error.

GitLab takes three REST calls: the default branch, the commit of the branch, and `.gitlab-ci.yml` at that
commit. With one file to read, client-go's typed calls are enough, and it retries a throttled request.

Cloning was tried first, with go-git (depth 1, a single ref, in memory), against a budget of 1 GiB and 60
seconds. On 2026-11-26, nodejs/node peaked at 1065 MiB and gitlab-org/gitlab at 2067 MiB, because a clone
fetches every file of the commit. go-git v5.19.3 has no filtered clone (`blob:none`), and a clone on disk took
79 seconds on gitlab-org/gitlab.
