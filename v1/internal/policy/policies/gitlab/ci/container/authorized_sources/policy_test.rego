package gitlab.ci.container.authorized_sources_test

import data.gitlab.ci.container.authorized_sources as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_untrusted_images if {
	deny := policy.deny with input as inputs.images
	{[f.code, f.job, f.line, f.message] | some f in deny} == {
		["ISSUE-101", "untrusted", 11, "Job `untrusted` uses image `ghcr.io/acme/tool:2` from an unauthorized source."],
		["ISSUE-101", "default", 2, "Job `default` uses image `docker.io/acme/base:1` from an unauthorized source."],
	}
}
