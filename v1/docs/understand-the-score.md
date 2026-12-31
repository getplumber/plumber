# Understand your Plumber Score

`plumber analyze` prints a report that ends with your score:

```
 ────────────────────────────────────────────────────────────────
 Plumber Score · acme/shop @ main · plumber v1.0.0

  ██████╗
 ██╔════╝  56 / 100
 ██║       ███████████████░░░░░░░░░░░░░
 ██║       One compromised third party is enough to reach your secrets or releases
 ╚██████╗
  ╚═════╝  0 critical   0 high   3 medium   1 low   2 info

 Failed: the minimum is 71
 To accept this score, run with --min-score C (or --min-score 56), or set it in .plumber.yaml:
     analyze:
       min_score: C
 ────────────────────────────────────────────────────────────────
```

| Part | What it says |
|---|---|
| The big letter | Who can attack your pipeline |
| `56 / 100` | Your points. 100 means no finding |
| `3 medium 1 low 2 info` | How many findings you have, by severity |
| `Failed: the minimum is 71` | The run fails, because it was started with `--min-score B` |
| The last lines | How to make the run pass with this score |

Three commands give you the result:

| Command | What it prints | Use it to |
|---|---|---|
| `plumber analyze` | The attack paths, then one line for each other finding | Know what can happen, and what to fix first |
| `plumber analyze --findings` | Every finding with its line and its fix, grouped by file | Fix your files one by one |
| `plumber analyze -o report.json` | The same report as `plumber analyze`, and a JSON file with the same result | Give the result to another tool |

The score and the exit code are the same each time. The report has colors on a terminal and in the logs of GitHub and
GitLab. `--no-color` turns them off.

## How it fits together

1. Plumber checks your files and settings. Each problem is a **finding**.
2. It looks at what an attacker could do with these findings. Each way to reach a secret or a release is an
   **attack path**.
3. The worst path gives the **letter**.
4. The worst path a finding is on gives its **severity**.
5. The **points** say where you are inside the letter.

So the same finding can be harmless in one repository and serious in another. An action that isn't pinned matters in the
job that holds your publishing token, and much less in a job that holds nothing.

## Findings: what is wrong

A finding is one problem, in one place:

```
  medium    GH-WORKFLOW-CONTAINER-2  Container image is not pinned by digest
     13 │   image: node:22
        │          ╚══╦══╝
        │             ╚═ Job publish uses image node:22 without a digest.
    Fix      add the digest of the image: image@sha256:<digest>
    Labels   CICD-SEC-3 · CWE-494
    Path     C  If node:22 is compromised, it can use NPM_TOKEN
```

| Part | What it says |
|---|---|
| `medium` | The [severity](#severities-what-to-fix-first), in this repository |
| `GH-WORKFLOW-CONTAINER-2` | The code of the problem. It never changes, so you can search for it |
| `13` | The line of your file. A setting of the repository has no line, and is under `settings` |
| The underlined text | The part of the line that is wrong |
| `Fix` | What to change |
| `Labels` | The public names of this problem. See [Labels](#labels-the-public-names-of-a-problem) |
| `Path` | The worst attack path this finding is on. Without this line, it is on no path |

The code tells you where the problem is. `GH-WORKFLOW-CONTAINER-2` is the second problem of the control
`github.workflow.container`:

| Start of the code | Where |
|---|---|
| `GH-WORKFLOW` | A GitHub Actions workflow |
| `GH-REPOSITORY` | The settings of a GitHub repository |
| `GL-CI` | A GitLab CI file |
| `GL-PROJECT` | The settings of a GitLab project |
| `MISE` | The mise files |

To read more about a problem, give its control to `plumber explain`:

```sh
plumber explain github.workflow.container
```

It also takes a check, such as `github.workflow.container.forbidden_tags`, or a group, such as `github.workflow`, to
list its controls. `plumber explain --list` prints every control.

## Attack paths: what an attacker can do

A path is one way to reach your secrets or releases, step by step:

```
 E  Anyone who opens an issue can use DEPLOY_KEY

    .github/workflows/triage.yml
    ╔═   4 │   issues:
    ║      │   anyone can open an issue
    ╠═  14 │   - run: echo "New issue ${{ github.event.issue.title }}"
    ║      │                          ╚══════════════╦══════════════╝
    ║      │                                         ╚═ FIX HERE: their text runs as code
    ╚▶  17 │   DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
           │   the job holds DEPLOY_KEY

    Fix      pass the text through an environment variable (env:), and quote it in the script
    Labels   CICD-SEC-4 · CWE-78 · T1677 · T1552
```

The attacker writes a command in the title of an issue. The workflow pastes the title into a script, so the command runs
in the job, and the job holds `DEPLOY_KEY`.

Follow the pipe from top to bottom:

| Part | What it says |
|---|---|
| `E` | The letter that this path gives |
| `╔═ 4` | Where the attacker starts, with the line of your file |
| `FIX HERE` | The line to change. When it is fixed, this path is closed |
| `╚▶ 17` | What the attacker reaches. A path can reach several things |
| `Barrier` | What may stop them, when there is something |
| `Fix` | What to change |
| `Labels` | The public names of the problem and of the attack. See [Labels](#labels-the-public-names-of-a-problem) |
| `Note` | Other paths have the same result, so this fix isn't enough alone |

### Where a path starts

| The path starts with | The title looks like |
|---|---|
| Someone you don't know, who opens an issue, a pull request or a merge request, or writes a comment | `Anyone who opens an issue can use DEPLOY_KEY` |
| A third party: the owner of an action, an image, an include, a script or a tool that your job runs | `If node:22 is compromised, it can use NPM_TOKEN` |
| A version with a known vulnerability (GitHub only) | `acme/build@v1 has a known vulnerability and can use NPM_TOKEN` |
| A version that is known to be malicious (GitHub only) | `acme/build@v1 is known to be malicious and can use NPM_TOKEN` |

Your own organization isn't a third party. The actions of GitHub and the components of GitLab aren't either.

### Where a path ends

A path ends at something worth stealing or changing: a secret, the cloud access of the job, or the right to write to the
repository, its packages or its releases. A job that has none of these is on no path, even with a finding.

### What a barrier is

A barrier may stop the attacker, but Plumber can't be sure that it does. For example:

- a member has to start the pipeline of a fork;
- an environment asks for an approval first;
- the job only runs when the issue has a label.

When Plumber is sure that the attacker is stopped, there is no path at all.

### When there are several paths

- **Two paths to the same secret** are shown separately, because each one has its own line to fix. Fix both: the letter
  stays the same while one is open. When they have the same title, a `Note` says so.
- **After the first five paths**, each one takes a single line. `-o report.json` has them all.
- **A path without `FIX HERE`** goes through a file of another repository, such as an action you import. You can't change
  that file: ask its owner to fix it, or stop importing it.

## The letter: who can attack you

| Letter | Points | Meaning | Example |
|---|---|---|---|
| E | 0 to 30 | Anyone can reach your secrets or releases today | The title of an issue runs as code in a job that holds a secret |
| D | 31 to 50 | A way in exists, but it needs something more, or something may block it | A member must first start the pipeline of a stranger's merge request |
| C | 51 to 70 | Nobody can attack you directly, but one compromised third party is enough | The job that publishes your package runs an action that its owner can change |
| B | 71 to 89 | Plumber found no way in from outside, but a protection is missing | The default branch isn't protected |
| A | 90 to 100 | Nothing significant | At most, some of your [team's own rules](#team-rules) aren't followed |

To find your letter, take the first line that is true:

| | Letter |
|---|---|
| A path starts with someone you don't know or with a malicious version, and has no barrier | E |
| Such a path exists, but it has a barrier | D |
| A path starts with a version that has a known vulnerability | D |
| A path starts with a third party that would have to be compromised first | C |
| There is no path, but a protection is missing | B |
| Nothing of the above | A |

The worst problem decides alone. Ten small problems never turn a B into a C, and closing nine paths out of ten doesn't
change the letter while the tenth is as bad.

Here is one workflow, fixed step by step:

| Change | Score | What is left |
|---|---|---|
| None | E 29 | The title of an issue runs as code, next to a secret |
| The title goes through an environment variable | C 70 | The job still runs an action that its owner can change |
| The action is pinned to a commit | A 99 | The action isn't from a source that the team trusts |
| The action comes from a trusted source | A 100 | Nothing |

## Severities: what to fix first

The severity of a finding comes from the worst path it is on:

| Severity | The finding is | Why fix it |
|---|---|---|
| `critical` | on a path that gives an E | Anyone can use it today |
| `high` | on a path that gives a D | It can be used if the barrier fails, or with a known vulnerability |
| `medium` | on a path that gives a C | It can be used the day a third party is compromised |
| `low` | on no path, but a protection is missing | It would make an attack easier |
| `info` | on no path, and only about a [team rule](#team-rules) | Your team asked for it |

Start with the highest severity: these findings hold your letter down. When they are all fixed, the letter goes up.

The severity can change when the finding itself doesn't. If you add a secret to a job, a `low` finding of that job can
become `medium`.

## The points: where you are inside the letter

The letter says who can attack you, and the points show your progress. They start at the top of the letter's range, and
never leave it. With a path, they go down with:

1. what the worst paths reach, for half of the range. One secret takes nothing. Five secrets, every secret of the
   repository, or the right to write to the repository take all of this half;
2. the number of paths that have the worst letter, for 30% of the range;
3. the number of findings, for 20% of the range.

The 56 above is a C, so it starts at 70 and can lose 19 points:

| | In this repository | Part of the range lost |
|---|---|---|
| What the paths reach | A secret, and the right to write to the repository | 50% |
| Number of paths | 3 | 20% |
| Number of findings | 6 | 6% |
| Total | | 76% of 19 points, so 14 |

Without a path, only the findings count:

| Findings left | Score |
|---|---|
| None | A 100 |
| 1 team rule | A 99 |
| 40 team rules | A 90 |
| 1 missing protection | B 89 |
| 10 missing protections | B 81 |

Fixing a finding never lowers the score.

## Team rules

Some findings only say that the repository doesn't follow a rule, such as a list of trusted owners, or that Plumber
couldn't know. Alone, they never take you below an A. On an attack path, they count like any other finding.

| Findings | About |
|---|---|
| `GH-WORKFLOW-USES-2`, `GL-CI-INCLUDE-4`, `GL-CI-INCLUDE-6`, `MISE-TASKS-1` | Something your team requires is missing |
| `GH-WORKFLOW-USES-7`, `GL-CI-IMAGE-1`, `GL-CI-INCLUDE-8`, `GL-CI-RUN-1`, `MISE-SOURCES-1`, `MISE-SOURCES-2`, `MISE-SOURCES-3`, `MISE-SOURCES-4` | A source that isn't in your trusted list |
| `GH-WORKFLOW-RUNNERS-1`, `GL-CI-RUNNERS-1` | A runner that isn't in your list |
| `GL-CI-INCLUDE-2`, `GL-CI-INCLUDE-5`, `GL-CI-INCLUDE-7`, `GL-CI-JOBS-1` | An outdated template, a forbidden override, or a job written in the file instead of included |
| `GL-PROJECT-MEMBERS-1`, `GL-PROJECT-MERGE-REQUEST-4`, `GL-PROJECT-SECURITY-POLICY-1` | Project settings that differ from what your team chose |
| `MISE-CONFIG-1`, `MISE-CONFIG-2`, `MISE-LOCKFILE-9`, `MISE-LOCKFILE-10` | How the repository uses mise |
| `GH-WORKFLOW-USES-10`, `GH-WORKFLOW-RUNNERS-2`, `GL-CI-RUNNERS-2`, `MISE-VERSIONS-2`, `GH-WORKFLOW-SYNTAX-1` | Plumber couldn't know, or the file isn't valid |

Every other finding that is on no path is a missing protection.

## Labels: the public names of a problem

Labels link a result to lists that security teams already know. They never change the score.

| Label | List | What it names |
|---|---|---|
| `CICD-SEC-4` | [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/) | The kind of risk |
| `CWE-78` | [CWE](https://cwe.mitre.org/) | The weakness in your file or settings |
| `T1677` | [MITRE ATT&CK](https://attack.mitre.org/) | What the attacker does. Only attack paths have it |

`plumber explain` gives the name and the link of each OWASP and CWE label. These are the ATT&CK labels:

| Label | Official name | The attacker |
|---|---|---|
| [`T1677`](https://attack.mitre.org/techniques/T1677/) | Poisoned Pipeline Execution | runs their own code or text in your pipeline |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001/) | Compromise Software Dependencies and Development Tools | takes over something your pipeline depends on |
| [`T1552`](https://attack.mitre.org/techniques/T1552/) | Unsecured Credentials | steals a secret |
| [`T1528`](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | steals the token that gives access to your cloud |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002/) | Compromise Software Supply Chain | changes your repository or your packages, and so reaches your users |

Some findings have no label, because no name in these lists fits them.

The names of ATT&CK and CWE are © 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation, under the [ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
and [CWE](https://cwe.mitre.org/about/termsofuse.html) terms of use.

## Why did my run fail?

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | The score is high enough | Nothing |
| 1 | The score is below the minimum | Fix the findings, or lower the minimum |
| 2 | The input is wrong, or the analysis failed | Read the error |
| 3 | A check didn't run, or a read failed | Read the list at the end of the report, after `degraded`. Often the token lacks a right |

By default a run needs 100 points, so any finding fails it. To accept less, give points or a letter:

```sh
plumber analyze --min-score B
```

```yaml
analyze:
  min_score: B
```

A letter is the lowest number of its range, so `B` is the same as 71.

## What the score doesn't know

- A check that didn't run takes no points, so the score of a run that exits 3 can be too high.
- With `--offline`, Plumber reads only your files. The settings of the repository and most imports aren't checked.
- A check that is off finds nothing. When it could start an attack path, the report ends with a warning that names what to
  turn on in `.plumber.yaml`. When a whole group is off, the warning names the group. The warning says "may": Plumber
  doesn't know what the check would find.
- The checks of mise are off by default. The warning names `mise` when a job installs tools with mise and holds something
  to steal or change. Plumber doesn't read the mise files then, so it can't tell whether a tool is a risk.
- A control that you left out with `--controls` or `--skip-controls` isn't counted, and gives no warning.
- When no check ran, there is no score.

## In the JSON report

| Key | What it holds |
|---|---|
| `plumberScore` | The letter and the points |
| `findings` | Every finding, with its code, severity, file and line |
| `paths` | Every attack path, with its letter, its title and its steps |

Each step of a path has a `kind`: `entry` is where the attacker starts, `link` lets them go further, `barrier` may stop
them, and `goal` is what they reach. A `link` with a `code` is a finding to fix. A `technique` is an ATT&CK label.
