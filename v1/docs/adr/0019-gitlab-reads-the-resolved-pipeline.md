# GitLab reads the resolved pipeline

On GitLab, a run reads the pipeline that GitLab itself builds, with includes, components, templates, `extends`,
`default`, `!reference` and anchors merged, and every check runs on it. There is no separate static step and resolve
step. This replaces the part of [ADR 0007](0007-resolve-what-one-gitlab-file-settles.md) that says the model doesn't
expand includes or CI/CD variables. The rest of ADR 0007 still holds offline and for the lines of each file.

The pipeline comes from `GET /projects/:id/ci/lint` at the analyzed commit. It needs only read access to the code and a
token, so a run works on a public project the user isn't a member of. The old CLI used the `ciConfig`
GraphQL query, which needs the Developer role and which GitLab deprecated in 18.1, and it sent one more query per
include. GitLab is read through REST only: the project call that resolves the target already gives the custom CI file
path and the token's access level, and GraphQL would add a second API for nothing.

The merged YAML has no lines, and the lint response lists the includes but not which jobs each one brought. So the
run also reads every included file once. The CI file and the includes of the analyzed project at that commit come
from a sparse clone ([ADR 0018](0018-read-a-remote-repository-through-a-sparse-clone.md)): its fetch starts with the
lint call, and one checkout brings their contents once the lint call has named them. The others are read in parallel
through the API: the files API for files of other projects (`project:` and component includes), a plain GET for
remote includes and templates. When the clone fails, the project's own files are read through the files API too. A token doesn't work on `/-/raw/`
URLs, so those aren't used. The files are merged the way GitLab merges them, includes first and the CI file on top,
keeping the file and line of every node. Each job of the resolved pipeline takes its values from the merged YAML,
where GitLab has already filled the component inputs, and its file and lines from the files. A job defined in an
included file points at that file: a relative path for a file of the analyzed project at that commit, the blob or raw
URL for any other, and the address of a component that GitLab gives no blob for. A job the CI file overrides points at the CI file. A job whose include can't be read keeps the CI file, with
line 0, and the run warns once per such include. A finding points at the line that fails, as before: the image
check reports the line of the image, and the file that holds that line, which can be the file of a job it extends or
of the default image.

An image is expanded with the YAML variables of its job, then the global ones, then the CI/CD variables of the project
and its ancestor groups, which win over both. The run reads the project's variables when the token is a Maintainer,
and each ancestor group's when it is a Maintainer of the project's group, all in parallel. A 403 leaves the variables
of that project or group out. Instance variables aren't read. Protected, masked, hidden, file and
environment-scoped variables aren't used: the run doesn't know whether the ref is protected or which environment a job
deploys to, and a masked value must not appear in a finding. A variable that stays unknown leaves the image as written,
and the check skips it as before.

`--offline` reads the files on disk: `.gitlab-ci.yml`, or the file `--ci-file` or `gitlab.ci_file` names, and its
`include:local` files, nested ones included. It sends no request, so includes from other projects, templates,
components and URLs aren't read. One warning counts them, and a run whose includes are all on disk says nothing. When
the lint call fails online, the run falls back to the same reading of the project's files through the API, with the
same count in its warning. Until the "not run" list and exit 3 exist (step 10, PR 8), that run exits 0 or 1.

Each run sends as few requests as it can and sends independent ones in parallel: the project and the commit, then the
lint call, the variables and the clone's fetch at once, then the included files. client-go's own rate limiter is off, since
it spaces requests a second apart on gitlab.com. GitLab's 429 and `Retry-After` still slow the run down when needed.
At `--log-level debug`, the run logs how many API requests it sent. The git traffic of the sparse clone isn't
counted: on gitlab-runner, it replaces 17 API requests.
