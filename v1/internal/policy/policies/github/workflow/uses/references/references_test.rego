package github.workflow.uses.references_test

import data.github.workflow.uses.references

external_cases := {
	"another repository": {"repository": "acme/a", "local": false, "want": true},
	"the analyzed repository": {"repository": "me/app", "local": false, "want": false},
	"no repository": {"repository": "", "local": false, "want": true},
	"a path": {"repository": "./setup", "local": true, "want": false},
}

test_external[name] if {
	some name, tc in external_cases
	{true | references.external({"local": tc.local, "repository": tc.repository}, "me/app")} == {true | tc.want}
}

subject_cases := {
	"a step": {"job": "build", "workflow": false, "want": "Job `build` uses the action `acme/a@v1`"},
	"a call": {"job": "build", "workflow": true, "want": "Job `build` calls the reusable workflow `acme/a@v1`"},
	"an action": {"job": "", "workflow": false, "want": "The action uses the action `acme/a@v1`"},
}

test_subject[name] if {
	some name, tc in subject_cases
	references.subject({"uses": "acme/a@v1", "job": tc.job, "workflow": tc.workflow}) == tc.want
}

official_cases := {"actions": true, "github": true, "acme": false}

test_official[owner] if {
	some owner, want in official_cases
	{true | references.official(owner)} == {true | want}
}
