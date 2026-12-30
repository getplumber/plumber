package lib.attack.github_test

import data.lib.attack.github

secrets(names) := {"permissions": [], "secrets": [{"name": name, "file": "a.yml", "line": 1} | some name in names]}

token(scope) := {"secrets": [], "permissions": [{"scope": scope, "level": "write", "file": "a.yml", "line": 1}]}

reaches := {
	"every secret": {"job": secrets(["KEY", "*"]), "want": true, "rank": [-1, -1, -2]},
	"the repository": {"job": token("contents"), "want": true, "rank": [-1, 0, -1]},
	"every permission": {"job": token("*"), "want": true, "rank": [-1, 0, -1]},
	"some secrets": {"job": secrets(["KEY", "TOKEN"]), "want": false, "rank": [0, 0, -2]},
	"the same secret twice": {"job": secrets(["KEY", "KEY"]), "want": false, "rank": [0, 0, -1]},
	"packages": {"job": token("packages"), "want": false, "rank": [0, 0, -1]},
	"nothing": {"job": secrets([]), "want": false, "rank": [0, 0, 0]},
}

test_whole[name] if {
	some name, tc in reaches
	github.whole(github.goals(tc.job)) == tc.want
}

test_rank[name] if {
	some name, tc in reaches
	github.rank(github.goals(tc.job)) == tc.rank
}

techniques := {
	"a secret": {"job": secrets(["KEY"]), "want": {"T1552"}},
	"the cloud access": {"job": token("id-token"), "want": {"T1528"}},
	"the repository": {"job": token("contents"), "want": {"T1195.002"}},
}

test_technique[name] if {
	some name, tc in techniques
	{goal.step.technique | some goal in github.goals(tc.job)} == tc.want
}
