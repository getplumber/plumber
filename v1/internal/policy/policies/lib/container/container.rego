# METADATA
# title: Container images
# description: |
#   The decisions both providers share about container images. The data
#   comes already shaped by Go: tags as written, repositories and the
#   patterns of exempt_images in canonical form.
package lib.container

# METADATA
# title: Forbidden tag
# description: The tag matches one of the forbidden tags. An image with no tag has none.
forbidden(tag, tags) if {
	tag != ""
	some pattern in tags
	glob.match(pattern, null, tag)
}

# METADATA
# title: Exempt image
# description: |
#   The repository matches one of config.exempt_images, and the tag is
#   forbidden: an exemption only covers a forbidden tag.
exempt(repository, tag, config) if {
	forbidden(tag, config.tags)
	some pattern in config.exempt_images
	glob.match(pattern, null, repository)
}

# METADATA
# title: Tag an image runs
# description: An image with neither tag nor digest runs latest, the tag Docker pulls.
tag(image) := "latest" if {
	image.tag == ""
	image.digest == ""
} else := image.tag
