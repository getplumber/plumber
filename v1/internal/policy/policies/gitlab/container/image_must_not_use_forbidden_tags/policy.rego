# METADATA
# title: Container images must not use forbidden tags
# description: |
#   The image of each job, its own or the one `extends` gives it, or the
#   default image when it has none and inherits it, must not use a forbidden
#   tag, and must be pinned by digest when the configuration asks for it.
package gitlab.container.image_must_not_use_forbidden_tags

import data.lib.images

# METADATA
# title: Forbidden tag or missing digest
# entrypoint: true
# description: The image of a job is on a forbidden tag (ISSUE-102) or has no digest (ISSUE-103).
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
	"job": job.name,
	"file": input.ci.path,
	# The CI/CD variables are not expanded, so a reference that holds one is
	# not the image the job runs.
	"unresolved": contains(image.ref, "$"),
	# An untagged reference keeps no tag, as in the old CLI.
	"default_tag": "",
} if {
	some job in input.ci.jobs

	# A trigger job starts another pipeline and runs no image.
	not object.get(job, "trigger", false)

	# The job's image, its own or from `extends`, else the default one.
	candidates := [i |
		some i in [object.get(job, "image", {}), _default_image(job)]
		i.ref != ""
	]
	image := candidates[0]
}

# _default_image is the default image for a job that takes it. A job that
# extends a job from an include may get its image there, so it is left alone.
_default_image(job) := input.ci.default if {
	job.inherit_default_image
	not object.get(job, "unresolved", false)
} else := {}
