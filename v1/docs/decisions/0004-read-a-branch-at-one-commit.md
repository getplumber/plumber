# Read a ref at one commit

A remote run resolves its ref, a branch, a tag or a commit SHA, to a commit and reads every file at that commit.

The ref goes to the commits API of the provider as the user wrote it. When a branch and a tag have the same name, the
provider chooses. The commit SHA is the way to be sure.

The ref is resolved through the API. The files of that commit are read from a sparse clone
([ADR 0018](0018-read-a-remote-repository-through-a-sparse-clone.md)), except those of the `gitlab` analyzer, which come
from the API ([ADR 0019](0019-gitlab-reads-the-resolved-pipeline.md)). Each request gives up after 60 seconds, body
included, and the clone gives up when git receives less than 1 KB a second for 60 seconds, so a provider that stalls
ends the run with an error.

Cloning was tried first, with go-git (depth 1, a single ref, in memory), against a budget of 1 GiB and 60
seconds. On 2026-11-26, nodejs/node peaked at 1065 MiB and gitlab-org/gitlab at 2067 MiB, because a clone
fetches every file of the commit. go-git v5.19.3 has no filtered clone (`blob:none`), and a clone on disk took
79 seconds on gitlab-org/gitlab. The files were then read through the API, until ADR 0018 replaced it with the
`git` binary, which filters the blobs.
