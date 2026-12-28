# METADATA
# title: Authorized runners
# description: |
#   The decisions both providers share about the runner a job asks for. A
#   request holds the labels of one job, or of one combination of its matrix:
#   GitLab tags, or the labels of runs-on with the runner group and the strings
#   the labels were split from. Each policy gives the labels of the runners its
#   provider operates, and says whether they count.
package lib.runners

# METADATA
# title: Requests that don't pass
# description: |
#   One verdict per request that asks for an unauthorized runner, or whose
#   variables decide whether it does. The outcome says which.
verdicts(requests, config, hosted) := [verdict |
	some request in requests
	verdict := _verdict(request, config, hosted)
]

_verdict(request, config, hosted) := {"outcome": "unauthorized", "request": request, "reason": reason} if {
	reason := _unauthorized(request, config, hosted)
} else := {"outcome": "unknowable", "request": request, "reason": reason} if {
	reason := _unknowable(request, config, hosted)
}

# METADATA
# title: Finding on a runner
# description: |
#   The code is the provider's for the outcome of the verdict. The capability is
#   empty when the rule applies to every job.
finding(codes, job, capability, verdict) := {
	"code": codes[verdict.outcome],
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": sprintf("Job %#q%s%s asks for %s %s.", [
		job.name,
		_has_capability(capability),
		_in_combination(verdict.request.matrix),
		_runner(verdict.request),
		verdict.reason,
	]),
}

# METADATA
# title: Labels that start with a text
# description: The pattern a policy gives for the labels of the hosted runners.
starting_with(prefix) := {
	"regex": $"^{prefix}",
	"prefix": prefix,
	"suffix": "",
	"literal": false,
	"variable": false,
}

_has_capability(capability) := "" if {
	capability == {}
} else := sprintf(" has the capability %#q (%#q) and", [capability.name, capability.tool])

_in_combination(matrix) := "" if {
	matrix == {}
} else := sprintf(" in the matrix combination %s", [concat(", ", pairs)]) if {
	pairs := [sprintf("`%s=%s`", [name, matrix[name]]) | some name in sort(object.keys(matrix))]
}

_runner(request) := sprintf("the runner group `%s`%s,", [request.group.text, _with(request.labels)]) if {
	request.group
} else := "no runner tag," if {
	request.labels == []
} else := sprintf("the runner %s,", [_labels(request.labels)])

_with(labels) := "" if {
	labels == []
} else := $" with the {_labels(labels)}"

_labels(labels) := sprintf("label `%s`", [labels[0].text]) if {
	count(labels) == 1
} else := sprintf("labels %s", [concat(", ", [sprintf("`%s`", [label.text]) | some label in labels])])

# METADATA
# title: Why the runner is unauthorized
# description: |
#   Undefined when the runner is authorized or only its variables decide. A
#   forbidden label comes first, then a hosted runner, then no entry of
#   authorized_runners that the request satisfies or could satisfy.
_unauthorized(request, config, hosted) := sprintf("and `%s` is a forbidden label", [forbidden[0]]) if {
	forbidden := [label.text |
		some pattern in config.forbidden_labels
		some label in _named(request)
		_matches(label, pattern)
	]
	forbidden != []
} else := $"which {hosted.runner} can pick up" if {
	config.forbid_github_or_gitlab_hosted_runners
	hosted.known
	not request.group
	every label in request.labels {
		_meets_one("certain", label, hosted.labels)
	}
} else := "which satisfies no authorized runner" if {
	config.authorized_runners != []
	not _satisfies("possible", request, config.authorized_runners)
}

# METADATA
# title: Why only the variables decide
# description: |
#   The first reason, in the order of _unauthorized, that the value of a
#   variable could make the runner unauthorized. It only holds for a request
#   that isn't unauthorized already.
_unknowable(request, config, hosted) := sprintf("and `%s` could hold a forbidden label", [possible[0]]) if {
	possible := [label.text |
		some pattern in config.forbidden_labels
		some label in _named(request)
		_could_match(label, pattern)
	]
	possible != []
} else := $"which {hosted.runner} could pick up depending on its expressions" if {
	config.forbid_github_or_gitlab_hosted_runners
	hosted.known
	not request.group
	every label in request.labels {
		_meets_one("possible", label, hosted.labels)
	}
} else := "whose expressions decide whether it is an authorized runner" if {
	config.authorized_runners != []
	not _satisfies("certain", request, config.authorized_runners)
}

_named(request) := array.concat(request.labels, request.written)

_meets_one(certainty, label, patterns) if {
	some pattern in patterns
	_meets(certainty, label, pattern)
}

_satisfies(certainty, request, entries) if {
	some entry in entries
	conditions := _conditions(request, entry)
	conditions != []
	every condition in conditions {
		some label in condition.labels
		_meets(certainty, label, condition.pattern)
	}
}

_conditions(request, entry) := array.concat(
	[{"pattern": pattern, "labels": _named(request)} | some pattern in entry.labels],
	[{"pattern": entry.group, "labels": [group | group := request.group]} | entry.group],
)

_meets(_, label, pattern) if _matches(label, pattern)

_meets("possible", label, pattern) if _could_match(label, pattern)

# METADATA
# title: The label matches the pattern
# description: |
#   A label that holds a variable matches when it does whatever the value: each
#   of its test values matches. A pattern that holds a variable itself is
#   compared with the label as written.
_matches(label, pattern) if {
	not _open(label.variable, pattern.variable)
	regex.match(pattern.regex, label.match)
}

_matches(label, pattern) if {
	_open(label.variable, pattern.variable)
	every value in label.values {
		regex.match(pattern.regex, value)
	}
}

_open(true, false)

# METADATA
# title: The label could match the pattern
# description: |
#   Some value of the label's variables could make it match: the fixed text
#   around the variables fits the start and the end of the pattern. A run
#   counter, such as github.run_id, only takes digits. A pattern with a GitHub
#   expression only matches a label as written.
_could_match(label, pattern) if {
	label.variable
	not pattern.github_expression
	pattern.regex
	_fits(label, pattern)
}

_fits(label, pattern) if {
	not label.digits
	_one_starts_other(label.prefix, pattern.prefix)
	_one_ends_other(label.suffix, pattern.suffix)
	_long_enough(label, pattern)
}

_fits(label, pattern) if {
	pattern.literal
	regex.match(label.digits, pattern.prefix)
}

_fits(label, pattern) if {
	label.digits
	not pattern.literal
	_starts_with_digits(label, pattern.prefix)
	_ends_with_digits(label, pattern.suffix)
}

_long_enough(_, pattern) if not pattern.literal

_long_enough(label, pattern) if count(pattern.prefix) >= count(label.prefix) + count(label.suffix)

_one_starts_other(a, b) if startswith(a, b)

_one_starts_other(a, b) if startswith(b, a)

_one_ends_other(a, b) if endswith(a, b)

_one_ends_other(a, b) if endswith(b, a)

_starts_with_digits(label, start) if startswith(label.prefix, start)

_starts_with_digits(label, start) if {
	startswith(start, label.prefix)
	rest := substring(start, count(label.prefix), -1)
	after := trim_left(rest, _digits)
	after != rest
	startswith(label.suffix, after)
}

_ends_with_digits(label, end) if endswith(label.suffix, end)

_ends_with_digits(label, end) if {
	endswith(end, label.suffix)
	rest := substring(end, 0, count(end) - count(label.suffix))
	before := trim_right(rest, _digits)
	before != rest
	endswith(label.prefix, before)
}

_digits := "0123456789"
