# METADATA
# title: Container images
# description: |
#   Checks container image references for the check
#   container.forbidden_tags, the same way on both providers.
package lib.images

# METADATA
# title: Forbidden tags and missing digests
# description: |
#   Returns the findings of the images: ISSUE-102 for an image on a forbidden
#   tag, ISSUE-103 for an image without a digest when the configuration asks
#   for one. Each image is an object with ref, job, file, line, unresolved
#   (the reference still holds a variable, so it is skipped) and default_tag
#   (the tag an untagged reference gets). config is the check's block of
#   .plumber.yaml: tags, must_be_pinned_by_digest and exempt_images.
#   An image on an exempt_images entry and on a forbidden tag is exempt from
#   both checks.
findings(images, config) := {f |
	some img in images
	not img.unresolved
	ref := parse(img.ref, img.default_tag)
	not _exempt(ref, config)
	some f in _image_findings(img, ref, config)
}

_image_findings(img, ref, config) := {f |
	some f in [
		_forbidden_tag(img, ref.tag, config),
		_not_pinned(img, ref, object.get(config, "must_be_pinned_by_digest", false)),
	]
	f != null
}

_forbidden_tag(img, tag, config) := {
	"code": "ISSUE-102",
	"file": img.file,
	"line": img.line,
	"job": img.job,
	"image": img.ref,
	"tag": tag,
	"message": sprintf("Job `%s` uses the forbidden tag `%s` of image `%s`.", [img.job, tag, img.ref]),
} if {
	_tag_forbidden(tag, config)
} else := null

_not_pinned(img, ref, pinned_by_digest) := {
	"code": "ISSUE-103",
	"file": img.file,
	"line": img.line,
	"job": img.job,
	"image": img.ref,
	"tag": ref.tag,
	"message": sprintf("Job `%s` uses image `%s` without a digest.", [img.job, img.ref]),
} if {
	pinned_by_digest == true
	ref.digest == ""
} else := null

_tag_forbidden(tag, config) if {
	tag != ""
	some pattern in object.get(config, "tags", [])
	glob.match(pattern, null, tag)
}

# METADATA
# title: Parse an image reference
# description: |
#   Splits ref into its name (with the registry), tag and digest. A
#   reference with neither tag nor digest gets default_tag. The tag colon is
#   the last one after the last slash: the one in localhost:5000/app is a
#   registry port.
parse(ref, default_tag) := {"name": parts[0], "tag": "", "digest": parts[1]} if {
	parts := split(ref, "@")
	count(parts) == 2
} else := {"name": substring(ref, 0, i), "tag": substring(ref, i + 1, -1), "digest": ""} if {
	i := _tag_colon(ref)
} else := {"name": ref, "tag": default_tag, "digest": ""}

_tag_colon(ref) := i if {
	colons := indexof_n(ref, ":")
	colons != []
	i := max(colons)
	i > _last_slash(ref)
}

_last_slash(ref) := max(slashes) if {
	slashes := indexof_n(ref, "/")
	slashes != []
} else := -1

_exempt(ref, config) if {
	_tag_forbidden(ref.tag, config)
	repo := canonical_repo(ref.name)
	some pattern in object.get(config, "exempt_images", [])
	glob.match(_canonical_pattern(pattern), null, repo)
}

# METADATA
# title: Canonical repository
# description: |
#   Returns the repository of an image name in one form: Docker Hub images
#   become docker.io/<namespace>/<name>, with library written out, and the
#   other Docker Hub hosts fold to docker.io. ${VAR} becomes $VAR.
canonical_repo(name) := _library_form(_hub_form(_fold_hub_alias(_normalize_var(name))))

_hub_aliases := {"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}

_fold_hub_alias(repo) := concat("/", array.concat(["docker.io"], array.slice(parts, 1, count(parts)))) if {
	parts := split(repo, "/")
	count(parts) > 1
	parts[0] in _hub_aliases
} else := repo

_hub_form(repo) := repo if {
	parts := split(repo, "/")
	count(parts) > 1
	_registry_host(parts[0])
} else := $"docker.io/{repo}"

_registry_host(segment) if regex.match(`[.:$]`, segment)

_registry_host("localhost")

_library_form(repo) := $"docker.io/library/{rest}" if {
	startswith(repo, "docker.io/")
	rest := substring(repo, count("docker.io/"), -1)
	not contains(rest, "/")
} else := repo

_canonical_pattern(pattern) := normalized if {
	normalized := _normalize_var(pattern)
	regex.match(`[*?\[{]`, split(normalized, "/")[0])
} else := canonical_repo(pattern)

_normalize_var(s) := regex.replace(s, `\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}`, `$$$1`)

# METADATA
# title: Untrusted sources
# description: |
#   Returns ISSUE-101 for each image whose source the configuration doesn't
#   trust. config is the check's block of .plumber.yaml: trusted_urls and
#   trust_docker_hub_official_images. The patterns match the reference as
#   registry/name:tag, with docker.io for an image with no registry and
#   default_tag for an untagged one.
untrusted(images, config) := {f |
	some img in images
	not img.unresolved
	ref := full_ref(img.ref, img.default_tag)
	not _trusted(ref, config)
	f := {
		"code": "ISSUE-101",
		"file": img.file,
		"line": img.line,
		"job": img.job,
		"image": img.ref,
		"message": sprintf("Job `%s` uses image `%s` from an unauthorized source.", [img.job, ref.full]),
	}
}

_trusted(ref, config) if {
	some pattern in object.get(config, "trusted_urls", [])
	glob.match(_normalize_var(pattern), null, ref.full)
}

_trusted(ref, config) if {
	config.trust_docker_hub_official_images == true
	ref.registry == "docker.io"
	not contains(ref.name, "/")
}

# METADATA
# title: Full reference
# description: |
#   Splits ref into registry, name and tag, and joins them back as full,
#   registry/name:tag. The first segment is the registry when it has a dot
#   or a port; else the registry is docker.io. The tag is the text after the
#   first colon of the rest, up to the next one, and default_tag when the
#   rest has no colon.
full_ref(ref, default_tag) := {"registry": registry, "name": name, "tag": tag, "full": _join(registry, name, tag)} if {
	[registry, rest] := _registry_and_rest(ref)
	parts := split(rest, ":")
	name := parts[0]
	tag := _tag(parts, default_tag)
}

_registry_and_rest(ref) := [_fold_hub_host(parts[0]), substring(ref, count(parts[0]) + 1, -1)] if {
	parts := split(ref, "/")
	count(parts) > 1
	regex.match(`[.:]`, parts[0])
} else := ["docker.io", ref]

_fold_hub_host(host) := "docker.io" if host in _hub_aliases

else := host

_tag(parts, default_tag) := parts[1] if {
	count(parts) > 1
} else := default_tag

_join(registry, name, "") := $"{registry}/{name}"

_join(registry, name, tag) := $"{registry}/{name}:{tag}" if tag != ""
