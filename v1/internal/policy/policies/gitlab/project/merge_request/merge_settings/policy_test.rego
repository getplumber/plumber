package gitlab.project.merge_request.merge_settings_test

import data.gitlab.project.merge_request.merge_settings as policy

settings := {
	"merge_method": "merge",
	"squash_option": "default_off",
	"merge_pipelines_enabled": false,
	"merge_trains_enabled": false,
	"allow_merge_on_skipped_pipeline": true,
	"resolve_outdated_diff_discussions": false,
	"printing_merge_request_link_enabled": true,
	"remove_source_branch_after_merge": true,
	"pipelines_must_succeed": false,
	"all_threads_must_be_resolved": false,
}

opposite := {
	"merge_method": "ff",
	"squash_option": "always",
	"merge_pipelines_enabled": true,
	"merge_trains_enabled": true,
	"allow_merge_on_skipped_pipeline": false,
	"resolve_outdated_diff_discussions": true,
	"printing_merge_request_link_enabled": false,
	"remove_source_branch_after_merge": false,
	"pipelines_must_succeed": true,
	"all_threads_must_be_resolved": true,
}

every_clause := [
	"All threads must be resolved is disabled (expected enabled)",
	"Merging on a skipped pipeline is enabled (expected disabled)",
	`Merge method is "Merge commit" (expected "Fast-forward merge")`,
	"Merged results pipelines are disabled (expected enabled)",
	"Merge trains are disabled (expected enabled)",
	"Pipelines must succeed is disabled (expected enabled)",
	"Printing the merge request link on push is enabled (expected disabled)",
	"Removing the source branch after merge is enabled (expected disabled)",
	"Resolving outdated diff discussions is disabled (expected enabled)",
	`Squash is "Allow, off by default" (expected "Always")`,
]

finding(clauses) := {
	"code": "GL-PROJECT-MERGE-REQUEST-4",
	"file": "",
	"line": 0,
	"message": $"Merge request settings do not match the policy: {concat(", ", clauses)}.",
}

test_merge_settings if {
	cases := [
		{"config": {}, "want": set()},
		{"config": settings, "want": set()},
		{"config": opposite, "want": {finding(every_clause)}},
		{"config": {"pipelines_must_succeed": false}, "want": set()},
		{
			"config": {"allow_merge_on_skipped_pipeline": false},
			"want": {finding(["Merging on a skipped pipeline is enabled (expected disabled)"])},
		},
		{
			"config": {"merge_method": "ff"}, "settings": {"merge_method": "semi_linear"},
			"want": {finding([`Merge method is "semi_linear" (expected "Fast-forward merge")`])},
		},
	]
	every c in cases {
		policy.deny == c.want with input as {"config": c.config, "settings": object.get(c, "settings", settings)}
	}
}
