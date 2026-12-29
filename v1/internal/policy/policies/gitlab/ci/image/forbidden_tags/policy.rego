# METADATA
# title: Container images must not use forbidden tags
# description: |
#   Each image the jobs run must not use a tag that matches one of
#   config.tags, and must be pinned by digest when
#   config.must_be_pinned_by_digest is on. An image on a forbidden tag whose
#   repository matches one of config.exempt_images raises neither. An image
#   whose variables can't be resolved is left out. An image with neither tag
#   nor digest runs latest, as GitLab pulls it.
package gitlab.ci.image.forbidden_tags

import data.lib.container

# METADATA
# title: Forbidden tag
# entrypoint: true
# description: An image is on a forbidden tag (GL-CI-IMAGE-2), or has no digest when one is required (GL-CI-IMAGE-3).
deny contains {
	"code": "GL-CI-IMAGE-2",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"refs": [image.ref],
	"tag": tag,
	"message": sprintf("Job `%s` uses the forbidden tag `%s` of image `%s`.", [image.job, tag, image.ref]),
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
	"code": "GL-CI-IMAGE-3",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"refs": [image.ref],
	"tag": tag,
	"message": sprintf("Job `%s` uses image `%s` without a digest.", [image.job, image.ref]),
} if {
	input.config.must_be_pinned_by_digest
	some image in input.images
	image.resolved
	image.digest == ""
	tag := container.tag(image)
	not container.exempt(image.repository, tag, input.config)
}
