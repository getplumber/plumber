# METADATA
# title: Container images must not use forbidden tags
# description: |
#   Each image that the jobs and the imported actions run must not use a tag that matches one of
#   config.tags, and must be pinned by digest when
#   config.must_be_pinned_by_digest is on. An image on a forbidden tag whose
#   repository matches one of config.exempt_images raises neither. An image
#   whose variables can't be resolved is left out. An image with neither tag
#   nor digest runs latest, as GitHub pulls it.
package github.workflow.container.forbidden_tags

import data.lib.container

# METADATA
# title: Forbidden tag
# entrypoint: true
# description: |
#   An image is on a forbidden tag (GH-WORKFLOW-CONTAINER-1), or has no digest
#   when one is required (GH-WORKFLOW-CONTAINER-2).
deny contains {
	"code": "GH-WORKFLOW-CONTAINER-1",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"refs": [image.ref],
	"tag": tag,
	"message": sprintf("%s uses the forbidden tag `%s` of image `%s`.", [user(image.job), tag, image.ref]),
} if {
	some image in input.images
	image.resolved
	tag := container.tag(image)
	container.forbidden(tag, input.config.tags)
	not container.exempt(image.repository, tag, input.config)
}

# METADATA
# title: Missing digest
deny contains {
	"code": "GH-WORKFLOW-CONTAINER-2",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"refs": [image.ref],
	"tag": tag,
	"message": sprintf("%s uses image `%s` without a digest.", [user(image.job), image.ref]),
} if {
	input.config.must_be_pinned_by_digest
	some image in input.images
	image.resolved
	image.digest == ""
	tag := container.tag(image)
	not container.exempt(image.repository, tag, input.config)
}

# METADATA
# title: What uses the image
# description: The job, or the imported action when the image isn't one of a job.
user(job) := "The action" if {
	job == ""
} else := $"Job `{job}`"
