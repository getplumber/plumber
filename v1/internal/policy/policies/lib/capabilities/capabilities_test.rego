package lib.capabilities_test

import data.lib.capabilities

exactly(text) := {"source": text, "regex": $"^{text}$"}

config(all_jobs) := {
	"applies_to": {"capabilities": ["deploy", "secrets"], "all_jobs": all_jobs},
	"capabilities": [
		{"name": "scan", "recognizers": [{"tool": "scan", "commands": [exactly("make")]}]},
		{"name": "deploy", "recognizers": [{"tool": "", "commands": [exactly("helm")], "images": [exactly("k8s")]}]},
		{"name": "secrets", "recognizers": [{"tool": "vault", "commands": [exactly("make"), exactly("helm")]}]},
	],
}

cases := {
	"every job": {"job": {}, "all_jobs": true, "want": [{}]},
	"nothing it can do": {"job": {"commands": ["ls"], "images": []}, "all_jobs": false, "want": []},
	"the first capability asked for": {
		"job": {"commands": ["make", "helm"]},
		"all_jobs": false, "want": [{"name": "deploy", "tool": "helm"}],
	},
	"an image before a command": {
		"job": {"commands": ["helm"], "images": ["k8s"]},
		"all_jobs": false, "want": [{"name": "deploy", "tool": "k8s"}],
	},
	"a script the job runs": {
		"job": {"scripts": ["ci.sh"]},
		"all_jobs": false, "want": [{"name": "secrets", "tool": "vault"}],
	},
}

test_in_scope[name] if {
	some name, tc in cases
	found := [scope | scope := capabilities.in_scope(tc.job, {"ci.sh": ["make"]}, config(tc.all_jobs))]
	found == tc.want
}
