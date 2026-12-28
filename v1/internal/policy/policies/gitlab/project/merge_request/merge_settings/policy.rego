# METADATA
# title: Merge settings
# description: |
#   Each merge request setting the policy sets must have the same value in
#   the project. A setting left out isn't checked.
package gitlab.project.merge_request.merge_settings

_subjects := {
	"all_threads_must_be_resolved": "All threads must be resolved is",
	"allow_merge_on_skipped_pipeline": "Merging on a skipped pipeline is",
	"merge_method": "Merge method is",
	"merge_pipelines_enabled": "Merged results pipelines are",
	"merge_trains_enabled": "Merge trains are",
	"pipelines_must_succeed": "Pipelines must succeed is",
	"printing_merge_request_link_enabled": "Printing the merge request link on push is",
	"remove_source_branch_after_merge": "Removing the source branch after merge is",
	"resolve_outdated_diff_discussions": "Resolving outdated diff discussions is",
	"squash_option": "Squash is",
}

_labels := {
	"merge_method": {
		"merge": "Merge commit",
		"ff": "Fast-forward merge",
		"rebase_merge": "Rebase and merge",
	},
	"squash_option": {
		"never": "Never",
		"always": "Always",
		"default_on": "Allow, on by default",
		"default_off": "Allow, off by default",
	},
}

_text(_, true) := "enabled"

_text(_, false) := "disabled"

_text(key, value) := sprintf("%q", [object.get(_labels[key], value, value)])

_deviations := [$"{subject} {_text(key, actual)} (expected {_text(key, wanted)})" |
	some key, subject in _subjects
	wanted := input.config[key]
	actual := input.settings[key]
	wanted != actual
]

# METADATA
# title: Non-compliant merge settings
# entrypoint: true
# description: The merge request settings of the project differ from the policy (GL-PROJECT-MERGE-REQUEST-4).
deny contains {
	"code": "GL-PROJECT-MERGE-REQUEST-4",
	"file": "",
	"line": 0,
	"message": $"Merge request settings do not match the policy: {concat(", ", _deviations)}.",
} if {
	_deviations != []
}
