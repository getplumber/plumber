# The score comes from the attack paths

The letter of the Plumber Score says who can attack the pipeline, so the worst attack path sets it: E, D or C
([ADR 0023](0023-attack-paths-start-from-findings.md)). Without a path, a missing protection gives a B, and anything
else an A. The old CLI adds up the severity of the findings instead, and gives an A to repositories that were attacked.

The number stays in the range of its letter and never changes it. It starts at the top of the range. What it can lose is
split in three:

| Share | What takes it |
|---|---|
| 50% | What the worst paths reach. One secret takes nothing, even held by several jobs. Five secrets or more, every secret of the repository or the right to write to it take it all |
| 30% | How many paths have the worst letter. One takes nothing, two take half of it, four take three quarters |
| 20% | How many findings there are. Ten weaknesses take half of it |

Without a path, only the findings count: a B loses half of its range with 11 weaknesses, and an A one point for each
convention, up to 10. A convention weighs a fifth of a weakness, once there is a weakness. Each share grows more slowly as
the count grows, so a fix still shows on a repository with many findings. Only 100 points means no finding. The points are
whole numbers from integer operations, because floating point can round differently on amd64 and arm64.

The severity of a finding comes from the worst path it is on ([glossary](../glossary.md)). So an unpinned action is
medium in the job that publishes, and low in a job that holds nothing. A path shows one line for each step, but several
findings can start it. Its policy returns the others in `also`, and they get the same severity.

A convention is a rule the team chose, such as a list of trusted sources or a required task. The page for users calls it
a [team rule](../understand-the-score.md#team-rules). The catalog marks its code with `Convention`, because the same
code can't be a convention in one repository and a weakness in another. A new code is a weakness unless it says
otherwise. The catalog keeps the fixed severity of each code only for the platform, until the platform reads the
calculated one.

There is no score when no check ran. A check that didn't run takes no points. When a read failed, the run exits 3
whatever the score. Offline, the checks that need the provider change neither the score nor the exit code.
