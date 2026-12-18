# Controls declare their needs

A control lists the data it reads, its needs, from a set its analyzer defines. The `gitlab` analyzer has `pipeline`,
`variables` and `project` (its path and hosts, which cost no request), the `github` analyzer `workflows`, and `mise` its `files`. A need says whether an offline run can
read it, and which paths it reads from the repository, if any. A control marks each need as required, or optional when
its policy copes without it: `container` reads `pipeline` and, optionally, `variables`, since an image whose variable
stays unknown is skipped. `functions` reads `pipeline` and, optionally, `project`: offline there is no project, so
no group is trusted.

`analyze` only builds the plan and runs it. The plan makes one sparse clone of the paths of the selected controls'
needs, then runs each analyzer once with its controls. The analyzer reads the needs of those controls, each once and
in parallel, builds one document, and evaluates every control on it in one query. A read that depends on another stays
inside one need: the `pipeline` need reads the lint result, then the includes it lists.

The provider is the connection: it resolves the ref to a commit, holds the token and an authenticated API client, and
makes the clone. The reads are in the analyzer, as functions of its needs. `internal/provider/gitlab` gives a
`Session`, and `internal/analyzer/gitlab` reads the lint result, the files, the includes and the variables through it.
Shared code names no need of a provider.

A required need that can't be read leaves its controls out, and the other controls run:

- offline, the plan leaves out a control with a required need that only the provider gives, and logs it. It also
  drops the optional needs that only the provider gives from the controls it keeps, so an analyzer reads exactly the
  needs of its controls, and a need with no read and no path is an error;
- online, a read that fails logs a warning that names the controls it leaves out. Until the "not run" list and exit 3
  exist (#802, step 9), the run's exit code doesn't change.

An optional need that can't be read logs a warning, and the control runs without it. A connection that fails is not
a need: when the analyzer can't open the provider's session, the run fails, as before.

The first version had a `Settings` flag on each control and a `Paths()` method on each analyzer. `analyze` asked the
provider for the files of every analyzer, and the GitLab provider read the whole resolved pipeline, variables
included, whatever the controls. A run of `functions` alone still listed the CI/CD variables of every group. Each new
read would have meant another provider method and another interface in the analyzer, such as `pipelineReader`.

Two other shapes were weighed. A document per control, each shaped by Go code next to its policy, would have meant one
evaluation per control and Go beside most policies. A remote and an offline version of each policy would have
repeated the same Rego, since a policy already copes with a missing optional need. What Rego can't tell apart is an
empty answer from a missing one: with no protections read, a protection policy would find nothing and the run would
look clean. A required need covers that case.

This has costs:

- A need that fails online is a warning, not an error, so a run can exit 0 with a control left out until step 9.
- The GitLab reads moved from `internal/provider/gitlab` to `internal/analyzer/gitlab`, and their tests run the real
  provider against an `httptest` server.
