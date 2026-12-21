package gitlab.pipeline.authorized_runners

# METADATA
# title: Why the tags are unauthorized
# description: |
#   Undefined when the tags are authorized or only their variables decide. A
#   forbidden label comes first, then a hosted runner, then no entry of
#   authorized_runners that the tags satisfy or could satisfy.
_unauthorized(tags) := sprintf("and %#q is a forbidden label", [forbidden[0]]) if {
	forbidden := [tag.text |
		some pattern in input.config.forbidden_labels
		some tag in tags
		_matches(tag, pattern)
	]
	forbidden != []
} else := "which a GitLab.com hosted runner can pick up" if {
	_hosted_forbidden
	_hosted(tags)
} else := "which satisfies no authorized runner" if {
	input.config.authorized_runners != []
	not _possibly_authorized(tags)
}

# METADATA
# title: Why only the variables decide
# description: |
#   The first reason, in the order of _unauthorized, that the value of a
#   variable could make the tags unauthorized. It only holds for tags that
#   aren't unauthorized already.
_unknowable(tags) := sprintf("and %#q could hold a forbidden label", [possible[0]]) if {
	possible := [tag.text |
		some pattern in input.config.forbidden_labels
		some tag in tags
		_could_match(tag, pattern)
	]
	possible != []
} else := "which a GitLab.com hosted runner could pick up depending on its expressions" if {
	_hosted_forbidden
	_possibly_hosted(tags)
} else := "whose expressions decide whether it is an authorized runner" if {
	input.config.authorized_runners != []
	not _authorized(tags)
}

_hosted_forbidden if {
	input.config.forbid_github_or_gitlab_hosted_runners
	input.host == "gitlab.com"
}

_hosted_label := {
	"source": "saas-*",
	"regex": "^saas-",
	"prefix": "saas-",
	"suffix": "",
	"literal": false,
	"variable": false,
}

_hosted(tags) if every tag in tags { _matches(tag, _hosted_label) }

_possibly_hosted(tags) if every tag in tags { _possibly_matches(tag, _hosted_label) }

_authorized(tags) if {
	some entry in input.config.authorized_runners
	_usable(entry.labels)
	every pattern in entry.labels {
		some tag in tags
		_matches(tag, pattern)
	}
}

_possibly_authorized(tags) if {
	some entry in input.config.authorized_runners
	_usable(entry.labels)
	every pattern in entry.labels {
		some tag in tags
		_possibly_matches(tag, pattern)
	}
}

_usable(labels) if {
	labels != []
	every pattern in labels {
		pattern.regex
	}
}

_possibly_matches(tag, pattern) if _matches(tag, pattern)

_possibly_matches(tag, pattern) if _could_match(tag, pattern)

# METADATA
# title: The tag matches the pattern
# description: |
#   A tag that holds a variable matches when it does whatever the value: each
#   of its test values matches. A pattern that holds a variable itself is
#   compared with the tag as written.
_matches(tag, pattern) if {
	not _open(tag.variable, pattern.variable)
	regex.match(pattern.regex, tag.text)
}

_matches(tag, pattern) if {
	_open(tag.variable, pattern.variable)
	every value in tag.values {
		regex.match(pattern.regex, value)
	}
}

# METADATA
# title: The tag could match the pattern
# description: |
#   Some value of the tag's variables could make it match: the fixed text
#   around the variables fits the start and the end of the pattern.
_could_match(tag, pattern) if {
	_open(tag.variable, pattern.variable)
	pattern.regex
	pattern.literal
	startswith(pattern.source, tag.prefix)
	endswith(pattern.source, tag.suffix)
	count(pattern.source) >= count(tag.prefix) + count(tag.suffix)
}

_could_match(tag, pattern) if {
	_open(tag.variable, pattern.variable)
	pattern.regex
	not pattern.literal
	_one_starts_other(tag.prefix, pattern.prefix)
	_one_ends_other(tag.suffix, pattern.suffix)
}

_open(true, false)

_one_starts_other(a, b) if startswith(a, b)

_one_starts_other(a, b) if startswith(b, a)

_one_ends_other(a, b) if endswith(a, b)

_one_ends_other(a, b) if endswith(b, a)
