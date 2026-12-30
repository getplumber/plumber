# Labels name a problem, they don't rank it

Security teams sort and report problems with public lists. So each issue code has the id of an OWASP CI/CD risk and of a
CWE weakness in the catalog, and the steps of an attack path have the id of a MITRE ATT&CK technique. They never change
the letter, the points or a severity: these lists say what a problem is, and only the attack paths say how bad it is here.

The ids come from the lists themselves, never from memory. A CWE that MITRE marks as discouraged for mapping isn't used,
even when its name fits, such as CWE-693. When no entry fits, there is no label: a wrong one is worse than none. A code
that isn't a convention always has an OWASP risk, and a test checks it.

The technique is on the step where it happens, in the policy that writes the step. A known vulnerability has none,
because the advisory doesn't say how it is used. The report prints the ids alone, and `explain` adds the official name
and the link of OWASP and CWE. We don't copy the text of OWASP, which is under CC BY-SA. MITRE allows the copy of its
names with its copyright notice, which is on the [page for users](../understand-the-score.md).
