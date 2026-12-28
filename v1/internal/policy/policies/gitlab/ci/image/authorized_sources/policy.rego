# METADATA
# title: Container images must come from authorized sources
# description: |
#   Each image the jobs run must have a source, registry/name:tag with the
#   tag it runs, that matches one of config.trusted_urls, or be an official
#   Docker Hub image when config.trust_docker_hub_official_images is on. An
#   image whose variables can't be resolved is left out.
package gitlab.ci.image.authorized_sources

import data.lib.container

# METADATA
# title: Untrusted image source
# entrypoint: true
# description: The image of a job comes from a source the configuration doesn't trust (GL-CI-IMAGE-1).
deny contains {
	"code": "GL-CI-IMAGE-1",
	"file": image.file,
	"line": image.line,
	"job": image.job,
	"image": image.ref,
	"message": sprintf("Job `%s` uses image `%s` from an unauthorized source.", [image.job, _source(image)]),
} if {
	some image in input.images
	image.resolved
	not _trusted(image)
}

_trusted(image) if {
	some pattern in input.config.trusted_urls
	glob.match(pattern, null, _source(image))
}

_trusted(image) if {
	input.config.trust_docker_hub_official_images
	image.official
}

_source(image) := image.source if {
	container.tag(image) == image.tag
} else := $"{image.source}:{container.tag(image)}"
