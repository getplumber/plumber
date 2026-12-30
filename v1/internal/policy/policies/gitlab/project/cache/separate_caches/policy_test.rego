package gitlab.project.cache.separate_caches_test

import data.gitlab.project.cache.separate_caches as policy

cases := {
	"shared": {"settings": {"ci_separated_caches": false}, "want": {"GL-PROJECT-CACHE-1"}},
	"separate": {"settings": {"ci_separated_caches": true}, "want": set()},
	"not read": {"settings": null, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	{f.code | some f in policy.deny} == tc.want with input as {"settings": tc.settings}
}
