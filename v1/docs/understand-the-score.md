# Understand your Plumber Score

`plumber analyze` prints its result in two places. The messages go to the terminal (stderr), and the full report goes to
stdout as JSON, or to a file with `-o report.json`.

```
WRN found 6 findings
WRN Plumber Score 56 / 100 (C), below the minimum of 71: one compromised third party is enough to reach your secrets or releases
  to accept this score, run with --min-score C (or --min-score 56), or set it in .plumber.yaml:
    analyze:
      min_score: C
```

| Part | What it says |
|---|---|
| `6 findings` | Six places in your configuration to look at |
| `56 / 100` | Your points. 100 means no finding |
| `(C)` | Who can attack your pipeline |
| `below the minimum of 71` | The run fails, because it was started with `--min-score B` |
| the last lines | How to make the run pass with this score |

## The letter: who can attack you

| Letter | Points | Meaning | Example |
|---|---|---|---|
| E | 0 to 30 | Anyone can reach your secrets or releases today | The title of an issue runs as code in a job that holds a secret |
| D | 31 to 50 | A way in exists, but it needs something more, or something may block it | A member must first start the pipeline of a stranger's merge request |
| C | 51 to 70 | Nobody can attack you directly, but one compromised third party is enough | The job that publishes your package runs an action that its owner can change |
| B | 71 to 89 | Plumber found no way in from outside, but a protection is missing | The default branch isn't protected |
| A | 90 to 100 | Nothing significant | At most, some of your team's own rules aren't followed |

The worst problem decides the letter. Ten small problems never turn a B into a C, and fixing nine ways in out of ten
doesn't change the letter while the tenth is still there.

## The attack paths: how they would do it

A path is one way to reach your secrets or releases, step by step. The report lists them under `paths`, the worst first:

```json
{
  "analyzer": "github",
  "grade": "C",
  "title": "If `acme/publish@v1` is compromised, it can use NPM_TOKEN",
  "steps": [
    {"kind": "entry", "file": ".github/workflows/release.yml", "line": 17, "text": "someone takes over `acme/publish@v1`"},
    {"kind": "link", "code": "GH-WORKFLOW-USES-3", "file": ".github/workflows/release.yml", "line": 17, "text": "the job `publish` runs `acme/publish@v1`, which its owner can change"},
    {"kind": "goal", "file": ".github/workflows/release.yml", "line": 19, "text": "the job holds `NPM_TOKEN`"}
  ]
}
```

| `kind` | What it is |
|---|---|
| `entry` | Where the attacker starts |
| `link` | What lets them go further. When it has a `code`, this is the finding to fix |
| `barrier` | What may stop them. It is why a path is a D and not an E |
| `goal` | What they reach |

To close a path, fix one link that has a `code`. `plumber explain` followed by the name of its control says how. For
`GH-WORKFLOW-USES-3` the control is `github.workflow.uses`: the `analyzer` and the `control` of the finding, joined by a dot.

## The severity: what to fix first

The severity of a finding depends on your repository. The same problem is serious in a job that publishes, and minor in a
job that holds nothing.

| Severity | The finding is |
|---|---|
| `critical` | on a path that gives an E |
| `high` | on a path that gives a D |
| `medium` | on a path that gives a C |
| `low` | on no path, but a protection is missing |
| `info` | on no path, and only about a [team rule](#team-rules) |

So start with the findings of the highest severity: they are the ones that hold your letter down.

## The points: where you are inside the letter

The points start at the top of the letter's range, and never leave it. With a path, they go down with:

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

## Why did my run fail?

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | The score is high enough | Nothing |
| 1 | The score is below the minimum | Fix the findings, or lower the minimum |
| 2 | The input is wrong, or the analysis failed | Read the error |
| 3 | A check didn't run, or a read failed | Read the list after `degraded:`. Often the token lacks a right |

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
- A control that you turned off or left out with `--controls` isn't counted.
- When no check ran, there is no score.
