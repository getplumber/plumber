# METADATA
# description: No comments in code, see docs/decisions/0001-no-comments-in-code.md
# related_resources:
#   - description: documentation
#     ref: https://github.com/getplumber/plumber/blob/release/v1/v1/docs/decisions/0001-no-comments-in-code.md
package custom.regal.rules.style["no-comments"]

import data.regal.ast
import data.regal.result

report contains result.fail(rego.metadata.chain(), result.location({"location": _location(block)})) if {
	some block in ast.comments.blocks
	not _instructs_a_tool(block)
}

_location(block) := sprintf("%d:%d:%d:%d", [first.row, first.col, first.row, first.col + count(first.text)]) if {
	first := block[0]
}

_instructs_a_tool(block) if block[0].text == "# METADATA"

_instructs_a_tool(block) if {
	some comment in block
	startswith(comment.text, "# regal ignore:")
}
