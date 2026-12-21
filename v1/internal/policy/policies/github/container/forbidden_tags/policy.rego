# METADATA
# title: Container images must not use forbidden tags
# description: |
#   Each image the jobs run must not use a tag that matches one of
#   config.tags, and must be pinned by digest when
#   config.must_be_pinned_by_digest is on. An image on a forbidden tag whose
#   repository matches one of config.exempt_images raises neither. An image
#   whose variables can't be resolved is left out. An image with neither tag
#   nor digest runs latest, as GitHub pulls it.
package github.container.forbidden_tags

import data.lib.container

# METADATA
# title: Forbidden tag
# entrypoint: true
# description: An image is on a forbidden tag (ISSUE-102), or has no digest when one is required (ISSUE-103).
deny contains {
	"code": "ISSUE-102",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"tag": _tag(image),
	"message": sprintf("Job `%s` uses the forbidden tag `%s` of image `%s`.", [image.job, _tag(image), image.ref]),
} if {
	some image in input.images
	image.resolved
	container.forbidden(_tag(image), input.config.tags)
	not container.exempt(image.repository, _tag(image), input.config)
}

# METADATA
# title: Missing digest
deny contains {
	"code": "ISSUE-103",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"tag": _tag(image),
	"message": sprintf("Job `%s` uses image `%s` without a digest.", [image.job, image.ref]),
} if {
	input.config.must_be_pinned_by_digest
	some image in input.images
	image.resolved
	image.digest == ""
	not container.exempt(image.repository, _tag(image), input.config)
}

_tag(image) := "latest" if {
	image.tag == ""
	image.digest == ""
} else := image.tag
