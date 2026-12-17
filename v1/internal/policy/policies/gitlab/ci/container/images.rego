# METADATA
# title: Container images of the GitLab CI jobs
# description: |
#   The images the checks of the container control read: the image of each
#   job, its own or the one `extends` gives it, or the default image when it
#   has none and inherits it. A trigger job runs no image.
package gitlab.ci.container

# METADATA
# title: Job images
# description: |
#   Each image with ref, line, job, file, unresolved (the reference still
#   holds a variable) and default_tag. An image with neither tag nor digest
#   counts as latest, the tag GitLab pulls.
images contains {
	"ref": image.ref,
	"line": image.line,
	"job": job.name,
	"file": _file(job, image),
	"unresolved": contains(image.ref, "$"),
	"default_tag": "latest",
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
