# GitHub imports are read level by level

A workflow imports actions and reusable workflows, and those import others. GitHub has no call that returns the merged
pipeline, as GitLab's lint does ([ADR 0019](0019-gitlab-reads-the-resolved-pipeline.md)), so the `github` analyzer
reads the imports itself when a check needs them (the `imports` need). They have their own place in the document,
`Imports`, next to the repository's workflows. A check about the repository's own workflows reads only those, and its
findings don't depend on whether another check asked for the imports.

The repository's own actions come from the sparse clone, or from the working directory offline. The need names
`action.yml` and `action.yaml` with no directory, so the clone holds the ones at any depth, before the run knows which
of them a workflow uses, and they cost no API request. It also holds the repository's symbolic links, since the runner
follows one to an action. Own reusable workflows are already among the workflows, except one called by the
repository's full name at another ref: that is another file, read like any import.

The imports from other repositories are read level by level: what the workflows and the own actions name, then what
those name. A level is one GraphQL query for each 50 imports, sent in parallel, with one aliased field per import, and a
second one when a check asks for its advisories. The field asks for the commit of the ref, `action.yml`, `action.yaml`
and `Dockerfile` (or the workflow's file), so one request tells a missing ref from a missing file. The old CLI sent at
least one request per import. Each value goes in a GraphQL variable, and a reference git or GitHub would refuse is left
out: an import is someone else's text.

The query also carries what the checks ask about an import: its repository's archived state and stars, the tag, branch and
object its ref names, whether its release is immutable, and the advisories of its repository. They come at no extra
request, and each is asked once per repository or ref, only when an enabled check reads it. GitHub can't go from a commit
to its tags, so a commit SHA whose action has advisories needs a second query. It lists the tags from the newest, up to
2,000 of them, and stops at the release that points at the commit. The old CLI sent one REST request for each of these
facts. GitHub sometimes gives up on a large query, so one that fails with a server error or a timeout is sent again in
halves, down to a single import. After three imports that fail alone, GitHub is taken as down and the rest isn't asked.

One check scans the source of the actions, and most scripts are bundles of 1 to 4 MB. GraphQL cuts a text at 512 KB, so
it only says which of the files exist, in the same query. Each one is then a REST request for its raw content at the
commit, 16 at a time and up to 16 MiB each. Each is scanned as soon as it is read, and only the commands are kept, for the
policy to judge.

Some organizations refuse the token of a CI job, even for their public actions. `aquasecurity`, which publishes
`trivy-action`, has an IP allow list that GitHub-hosted runners aren't on. On github.com, v1 then reads that repository
without the token. `git-upload-pack` lists its branches and tags with their commits, and `raw.githubusercontent.com`
serves its files, and neither uses the API quota. The advisories come from GitHub's own database and the stars from
`GET /repos`, and both still accept the token. Two reads cost one of the 60 requests an hour that an
address has without a token: the release of a tag, and what a pinned SHA is when no action is found at it. The raw host gives a
symbolic link as the path it leads to, so a one-line file that names another file of the repository is taken as a link. A
private repository stays a failed read, because these addresses refuse it too. A run without a token reads every import
this way. The
[test on a runner](https://github.com/getplumber-examples/github-actions-miscellaneous-knowledge/tree/test/2026-12-30-organization-refuses-token)
shows what GitHub answers. The old CLI needed a second token for this, in `PLUMBER_METADATA_TOKEN`, and pull requests
from forks don't get such a secret.

A relative reference follows the runner. In a step, `./x` is a directory of the workspace, so of the analyzed
repository, even when an imported action writes it. In a job's `uses`, `./x.yml` is in the repository of the workflow
that calls it. `$/x` is always in the repository of the file that writes it. An own action that isn't in the
repository isn't an error: a job can check out another repository there first.

Each import is read once per run, whatever the number of jobs that use it, and a cycle stops there. So one line of an
import gives one finding, at its URL. The analyzer adds the chain to the message after the evaluation, starting at the
workflow, so a policy doesn't handle it. When several paths lead to an import, the message names the shortest one.

The old CLI copied the steps of an action into each job that used it, and pointed its findings at the `uses:` line of
the workflow. That repeated a finding per job, and hid the line to fix. Like v1, it skipped a step whose `if` is false for
the inputs of that call. v1 checks a file once, so it leaves a step out only when no call can run it.

Go decides that before any check, because it is about which steps run. It only reads conditions that compare inputs
with texts. An input whose value isn't known, such as an expression or a number, which the runner rewrites, keeps the
step. The imports that only such a step names are still read.

A run reads up to 100 nested imports, the ones another repository names. What the repository itself names isn't counted.
An import that can't be read, or is past that limit, is a failed read: the run lists it and exits 3. So is a file that
is a symbolic link in another repository, whose text is only the path it leads to. An action that is only a `Dockerfile`
has no steps to check, so only `mutable_remote_code` reads it. On GitHub Enterprise Server, imports are looked up on
that server alone, so its token never goes to github.com.
