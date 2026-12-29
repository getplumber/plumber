package gitlab.ci.cache.unprotected_caches_test

import data.gitlab.ci.cache.unprotected_caches as policy

cache := {
	"name": "npm", "fallback_keys": [], "policy": "", "unprotected": true,
	"file": ".gitlab-ci.yml", "line": 4,
}

cases := {
	"unprotected": {"cache": {}, "want": {{
		"code": "GL-CI-CACHE-1",
		"file": ".gitlab-ci.yml",
		"line": 4,
		"job": "publish",
		"refs": ["npm"],
		"message": "Job `publish` restores the cache `npm`, which any unprotected branch can write.",
	}}},
	"protected": {"cache": {"unprotected": false}, "want": set()},
	"only saved": {"cache": {"policy": "push"}, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	jobs := [{"name": "publish", "caches": [object.union(cache, tc.cache)]}]
	policy.deny == tc.want with input as {"jobs": jobs}
}
