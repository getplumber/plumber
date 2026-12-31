# GitLab reads the resolved pipeline

On GitLab, a run reads the pipeline that GitLab itself builds, with includes, components, templates, `extends`,
`default`, `!reference` and anchors merged, and every `gitlab.ci` check runs on it. The `gitlab.project` checks read the
settings of the project. This replaces the part of [ADR 0007](0007-resolve-what-one-gitlab-file-settles.md) that says
the model doesn't expand includes or CI/CD variables. The rest of ADR 0007 still holds offline and for the lines of each
file.

The pipeline comes from `GET /projects/:id/ci/lint` at the analyzed commit. It needs only read access to the code and a
token, so a run works on a public project the user isn't a member of. The old CLI used the `ciConfig`
GraphQL query, which needs the Developer role and which GitLab deprecated in 18.1, and it sent one more query per
include. GitLab is read through REST: the project call that resolves the target already gives the custom CI file
path and the token's access level. GraphQL serves only what REST doesn't have: the versions of a CI/CD catalog
component and the security policy project.

The merged YAML has no lines, and the lint response lists the includes but not which jobs each one brought. So the run
also reads every included file once, in parallel, through the API: the files API for files of a project (local,
`project:` and component includes), a plain GET for remote includes and templates. GitLab doesn't accept a token on
`/-/raw/` URLs. So the run uses these URLs only for remote includes and templates, which need no token. The files are
merged the way GitLab merges them, includes first and the CI file on top, keeping the file and line of every node. Each
job of the resolved pipeline takes its values from the merged YAML, where GitLab has already filled the component
inputs, and its file and lines from the files. A job defined in an included file points at that file: a relative path
for a file of the analyzed project at that commit, the blob or raw URL for any other, and the address of a component
that GitLab gives no blob for. GitLab bundles its own components, such as `components/sast`, and gives none for them.
Their version can be partial (`3`, `~latest`), so the run picks the newest release of the catalog that matches, as
GitLab does, and reads the component and its local files there. A job the CI file overrides points at the CI file. A job whose include can't be read
keeps the CI file, with line 0. The run warns once per such include, lists it as a failed read and exits 3. A finding
points at the line that fails: the image check reports the line of the image, and the file that holds that line, which
can be the file of a job it extends or of the default image.

Images, services, caches and environment names are expanded. A variable is looked up in the CI/CD variables of the
project and its ancestor groups, then in the YAML variables of the job, then in the global ones that the job inherits
(`inherit: variables`). GitLab copies the default image into each job before it expands it, so the variables of the job
count there too.
`CI_TEMPLATE_REGISTRY_HOST` has a built-in value when none of them sets it. The run reads the project's variables when
the token is a Maintainer or GitLab doesn't give its role, and each ancestor group's when it is a Maintainer of the
project's group, all in parallel. A 401, 403 or 404 leaves the variables of that project or group out. Any other error
is a failed read, and the run exits 3. Instance variables aren't read. Protected, masked, hidden, file and
environment-scoped variables aren't used to expand anything: the run doesn't know whether the ref is protected or which
environment a job deploys to, and a masked value must not appear in a finding. A variable that stays unknown leaves the
image as written, and the check skips it.

`--offline` reads the files on disk: `.gitlab-ci.yml`, or the file `--ci-file` or `gitlab.ci.file` names, and its
`include:local` files, nested ones included. It sends no request, so includes from other projects, templates,
components and URLs aren't read. One warning counts them, and a run whose includes are all on disk says nothing. When
the lint call fails online, the run falls back to the same reading of the project's files through the API, with the
same count in its warning. That run exits 3, unless the lint call failed because GitLab finds the pipeline invalid. It
still exits 3 when the pipeline is invalid because of an include that is "not found or access denied": GitLab gives the
same error for a project that doesn't exist and for one the token can't read. In this fallback, `include:local` with a
wildcard lists at most 100 folders through the API, or 10 without a token.

The CI file of a project can be in another project (`ci.yml@group/project:ref`) or at a URL. The lint API looks for that
path in the analyzed project and answers that the file is missing, so the run doesn't call it. It reads the file where
it is, with its `include:local` files, and exits 3 because the other includes aren't resolved. Sending the content to
`POST /projects/:id/ci/lint` would resolve them, but it needs a token with the `api` scope, which can write.

`**/` in an `include:local` also matches the folder itself: `ci/**/*.yml` finds `ci/a.yml`. GitLab's documentation says
that it matches subfolders only. That was true up to GitLab 18.0, and GitLab 18.6 and later match both
(`Repository#search_files_by_wildcard_path`).

Each run sends as few requests as it can and sends independent ones in parallel: the project and the commit, then the
lint call, the CI file and the variables at once, then the included files. The `gitlab` analyzer sends these reads
itself, through the session of the provider, and reads the variables only when a selected control needs them
([ADR 0021](0021-checks-declare-their-needs-and-build-their-input.md)). client-go's own rate limiter is off, since it
spaces requests a second apart on gitlab.com. GitLab's 429 and `Retry-After` still slow the run down when needed. At
`--log-level debug`, the run logs how many requests it sent. The git traffic of a sparse clone isn't counted, and the
`gitlab` analyzer needs none.
