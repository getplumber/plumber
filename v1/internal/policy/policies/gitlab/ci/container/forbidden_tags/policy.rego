# METADATA
# title: Container images must not use forbidden tags
# description: |
#   The image of each job, its own or the one `extends` gives it, or the
#   default image when it has none and inherits it, must not use a forbidden
#   tag, and must be pinned by digest when the configuration asks for it.
package gitlab.ci.container.forbidden_tags

import data.lib.images

# METADATA
# title: Forbidden tag or missing digest
# entrypoint: true
# description: The image of a job is on a forbidden tag (ISSUE-102) or has no digest (ISSUE-103).
deny := images.findings(_images, input.config)

_images contains {
	"ref": image.ref,
	"line": image.line,
	"job": job.name,
	"file": _file(job, image),
	"unresolved": contains(image.ref, "$"),
	"default_tag": "",
} if {
	some job in input.ci.jobs

	not object.get(job, "trigger", false)

	candidates := [i |
		some i in [object.get(job, "image", {}), _default_image(job)]
		i.ref != ""
	]
	image := candidates[0]
}

_default_image(job) := input.ci.default if {
	job.inherit_default_image
	not object.get(job, "unresolved", false)
} else := {}

_file(job, image) := image.file if {
	object.get(image, "file", "") != ""
} else := job.file if {
	object.get(job, "file", "") != ""
} else := input.ci.path
