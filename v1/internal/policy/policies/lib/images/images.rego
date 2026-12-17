# METADATA
# title: Container images
# description: |
#   Checks container image references for the checks of the container
#   control, the same way on both providers.
package lib.images

# METADATA
# title: Forbidden tags and missing digests
# description: |
#   Returns the findings of the images: ISSUE-102 for an image on a forbidden
#   tag, ISSUE-103 for an image without a digest when the configuration asks
#   for one. Each image is an object with ref, job, file, line and
#   unresolved (the reference still holds a variable, so it is skipped). An
#   untagged reference is on latest. config is the check's block of
#   .plumber.yaml: tags, must_be_pinned_by_digest and exempt_images.
#   An image on an exempt_images entry and on a forbidden tag is exempt from
#   both checks.
findings(images, config) := {f |
	some img in images
	not img.unresolved
	ref := parse(img.ref)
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

_forbidden_tag(img, tag, config) := object.union(
	_finding(img, "ISSUE-102", sprintf("Job `%s` uses the forbidden tag `%s` of image `%s`.", [img.job, tag, img.ref])),
	{"tag": tag},
) if {
	_tag_forbidden(tag, config)
} else := null

_not_pinned(img, ref, pinned_by_digest) := object.union(
	_finding(img, "ISSUE-103", sprintf("Job `%s` uses image `%s` without a digest.", [img.job, img.ref])),
	{"tag": ref.tag},
) if {
	pinned_by_digest == true
	ref.digest == ""
} else := null

_finding(img, code, message) := {
	"code": code,
	"file": img.file,
	"line": img.line,
	"job": img.job,
	"image": img.ref,
	"message": message,
}

_tag_forbidden(tag, config) if {
	tag != ""
	some pattern in object.get(config, "tags", [])
	glob.match(pattern, null, tag)
}

# METADATA
# title: Parse an image reference
# description: |
#   Splits ref into its name (with the registry), tag and digest. A
#   reference with neither tag nor digest is on latest. The tag colon is
#   the last one after the last slash: the one in localhost:5000/app is a
#   registry port.
parse(ref) := {"name": parts[0], "tag": "", "digest": parts[1]} if {
	parts := split(ref, "@")
	count(parts) == 2
} else := {"name": substring(ref, 0, i), "tag": substring(ref, i + 1, -1), "digest": ""} if {
	i := _tag_colon(ref)
} else := {"name": ref, "tag": "latest", "digest": ""}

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

_fold_hub_alias(repo) := concat("/", array.concat([_fold_hub_host(parts[0])], array.slice(parts, 1, count(parts)))) if {
	parts := split(repo, "/")
	count(parts) > 1
} else := repo

_fold_hub_host(host) := "docker.io" if host in _hub_aliases

else := host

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
#   full_ref writes it.
untrusted(images, config) := {f |
	patterns := {_normalize_var(p) | some p in object.get(config, "trusted_urls", [])}
	some img in images
	not img.unresolved
	ref := full_ref(img.ref)
	not _trusted(ref, patterns, object.get(config, "trust_docker_hub_official_images", false))
	f := _finding(img, "ISSUE-101", sprintf("Job `%s` uses image `%s` from an unauthorized source.", [img.job, ref.full]))
}

_trusted(ref, patterns, _) if {
	some pattern in patterns
	glob.match(pattern, null, ref.full)
}

_trusted(ref, _, true) if {
	ref.registry == "docker.io"
	not contains(ref.name, "/")
}

# METADATA
# title: Full reference
# description: |
#   Splits ref into registry and name, and writes it as full,
#   registry/name:tag or registry/name@digest. The first segment is the
#   registry when it is a host, as canonical_repo reads it; else the
#   registry is docker.io. The Docker Hub hosts fold to docker.io, and no
#   library is added. The rest is read as parse reads it.
full_ref(ref) := {"registry": registry, "name": p.name, "full": full} if {
	[registry, rest] := _registry_and_rest(ref)
	p := parse(rest)
	full := concat("", [registry, "/", p.name, _suffix(":", p.tag), _suffix("@", p.digest)])
}

_registry_and_rest(ref) := [_fold_hub_host(parts[0]), substring(ref, count(parts[0]) + 1, -1)] if {
	parts := split(ref, "/")
	count(parts) > 1
	_registry_host(parts[0])
} else := ["docker.io", ref]

_suffix(_, "") := ""

_suffix(sep, s) := $"{sep}{s}" if s != ""
