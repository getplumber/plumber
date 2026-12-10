# METADATA
# title: Container images must not use forbidden tags
# description: |
#   The container images of the workflows' jobs, and the images their
#   `uses: docker://` steps run, must not use a forbidden tag, and must be
#   pinned by digest when the configuration asks for it.
package github.container.image_must_not_use_forbidden_tags

import data.lib.images

# METADATA
# title: Forbidden tag or missing digest
# entrypoint: true
# description: An image of a job is on a forbidden tag (ISSUE-102) or has no digest (ISSUE-103).
# custom:
#   control: container.image_must_not_use_forbidden_tags
#   issues:
#     - code: ISSUE-102
#       severity: medium
#     - code: ISSUE-103
#       severity: high
deny := images.findings(_images, input.config)

_images contains {
	"ref": image.ref,
	"line": image.line,
	"job": job.id,
	"file": workflow.path,
	"unresolved": contains(image.ref, "${{"),
	"default_tag": "latest",
} if {
	some workflow in input.workflows
	some job in workflow.jobs
	some image in _job_images(job)
}

_job_images(job) := array.concat(
	_container_images(object.get(job, "container", {})),
	[{"ref": ref, "line": step.line} |
		some step in object.get(job, "steps", [])
		ref := trim_prefix(step.uses, "docker://")
		ref != step.uses
	],
)

_container_images(container) := [{"ref": ref, "line": container.line} | some ref in container.resolved] if {
	object.get(container, "resolved", []) != []
} else := [container] if {
	container.ref != ""
} else := []
