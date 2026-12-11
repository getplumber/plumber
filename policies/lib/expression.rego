# Package lib.expression reads what a GitHub `${{ }}` expression can expand
# to (#624). A comparison, a `!`, or a contains() / startsWith() /
# endsWith() call expands to true or false whatever its operands hold, so
# a free-text field inside one never reaches the script. `||` expands to
# either operand. `&&` expands to its right operand, or to its left one
# when that is falsy, and the only falsy text is the empty string: a field
# on the left of `&&` never reaches the script, one on the right does.
# Checked on GitHub over 9 payloads:
# getplumber-examples/github-actions-miscellaneous-knowledge, branches
# test/2026-11-20-boolean-expressions and test/2026-12-11-and-left-operand.
package lib.expression

import rego.v1

# untrusted: an expression in s can expand to text one of patterns
# matches, its boolean-valued parts left out.
untrusted(s, patterns) if {
	some e in regex.find_n(`\$\{\{[^}]*`, s, -1)
	regex.match(patterns[_], reduced(e))
}

# reduced is e, a `${{ …` match, with every part whose text cannot come
# out removed: a boolean-valued part, or the left operand of `&&`. An
# injection pattern that still matches it names a field whose text can
# reach the script. An index holding a name is that property first, so
# x['body'] reads as x.body. An expression it cannot read (nesting deeper
# than three groups, an unterminated literal) keeps all its parts, so it
# fires.
reduced(e) := r if {
	s := regex.replace(trim_prefix(_named(e), "${{"), `'(?:[^']|'')*'`, " __s__ ")
	t := _pass(_pass(_pass(s)))
	not regex.match(`[()'\[\]]`, t)
	r := concat(" ", ["${{", _reaching(t)])
} else := _named(e)

_named(e) := regex.replace(e, `\[\s*'([A-Za-z0-9_-]+)'\s*\]`, ".${1}")

# _pass reduces the innermost groups and indexes of s, in this order:
#   - any other index (a number, an expression) becomes x.__i__, so
#     x[0].message still reads as a message and a comparison holding one
#     stays a comparison;
#   - a boolean call or a negated group becomes __b__;
#   - any other call becomes the arguments that can come out of it: its
#     value can be one of them. One still holding an index waits for the
#     next pass, so an `&&` inside the index is not read as the call's;
#   - a bare group (not after a function name, whose turn comes on the
#     next pass) becomes __b__ when it is one side of a comparison or the
#     left operand of `&&`, and what can come out of it otherwise.
_pass(s) := t if {
	i := regex.replace(s, `\s*\[[^\[\]()]*\]`, ".__i__")
	a := regex.replace(i, `(?i)\b(contains|startswith|endswith)\s*\([^()]*\)`, " __b__ ")
	b := regex.replace(a, `!\s*\([^()]*\)`, " __b__ ")
	calls := regex.find_all_string_submatch_n(`\b[A-Za-z_][A-Za-z0-9_]*\s*\(([^()\[\]]*)\)`, b, -1)
	c := strings.replace_n({m[0]: concat("", [" ", _reaching(m[1]), " "]) | some m in calls}, b)
	groups := regex.find_all_string_submatch_n(`(^|[^A-Za-z0-9_\s])(\s*)\(([^()\[\]]*)\)(\s*[=!<>&]?)`, c, -1)
	t := strings.replace_n({m[0]: concat("", [m[1], m[2], _group(m[1], m[3], m[4]), m[4]]) | some m in groups}, c)
}

_group(before, content, after) := " __b__ " if {
	_only_tested(before, after)
} else := concat("", [" ", _reaching(content), " "])

# _only_tested: the group sits right after or right before a comparison
# operator, or right before `&&`, so its own text does not come out.
_only_tested(before, _) if before in {"=", "<", ">"}

_only_tested(_, after) if trim_space(after) != ""

# _reaching is what can come out of s, which has no group left in it: for
# each call argument and each `||` operand, the last operand of its `&&`
# chain, unless that is boolean. `&&` binds tighter than `||`. The parts are
# joined with `||`, which reads the same wherever s was.
_reaching(s) := concat(" || ", kept) if {
	kept := [o |
		some part in regex.split(`,|\|\|`, s)
		chain := split(part, "&&")
		o := trim_space(chain[count(chain) - 1])
		not _boolean_operand(o)
	]
	count(kept) > 0
} else := "__b__"

# _boolean_operand: o, the last operand of an `&&` chain with no group left
# in it, expands to true or false. Comparisons bind tighter than `&&` and
# `||`, so an operand holding one is a comparison.
_boolean_operand(o) if o in {"__b__", "true", "false"}

_boolean_operand(o) if startswith(o, "!")

_boolean_operand(o) if regex.match(`==|!=|<|>`, o)
