# Package lib.expression reads the `${{ … }}` expressions of a GitHub
# Actions script (#631) for the rules that look for an untrusted field
# reaching a shell or a file: ISSUE-207 (template_injection) and ISSUE-209
# (github_env_injection). Both rules read an expression the same way, so the
# reading lives here once.
package lib.expression

import rego.v1

# A single-quoted string literal, '' being an escaped quote.
_string := `'(?:''|[^'])*'`

# find is the expressions in s, each from its `${{` up to the first `}`
# outside a string literal: a `}` inside one, as in format('{0}', …), does
# not end the expression.
find(s) := regex.find_n(sprintf(`\$\{\{(?:%s|[^'}])*`, [_string]), s, -1)

# normalize is e written the one way the rules' patterns match. Property
# names are case-insensitive (github.event.issue.Title) and can be read
# with an index (github.event.comment['body'], github['head_ref']), so e
# is lowercased and each ['name'] becomes .name.
normalize(e) := regex.replace(lower(e), `\['([a-z_][a-z0-9_-]*)'\]`, ".$1")

# raw is the normalized e with each toJSON(...) call removed: what is left
# reaches the output raw. toJSON escapes the newline of the value it wraps,
# but fromJSON undoes it, so a toJSON fed straight into fromJSON is kept.
raw(e) := regex.replace(_keep_fromjson(normalize(e)), sprintf(`\btojson\s*\(%s\)`, [_args]), "")

_keep_fromjson(e) := regex.replace(e, `\bfromjson\s*\(\s*tojson\s*\(`, "fromjson((")

# _args is the arguments of a call: string literals, anything but quotes,
# parentheses and `}`, and calls nested up to three deep (toJSON(join(…)),
# toJSON(format('{0}', fromJSON(…)))). RE2 has no recursion, so a call
# nested deeper is not removed and its field stays flagged.
_args := _nest(_nest(_nest(_flat)))

_flat := sprintf(`(?:%s|[^'()}])*`, [_string])

_nest(inner) := sprintf(`(?:%s|[^'()}]|\(%s\))*`, [_string, inner])
