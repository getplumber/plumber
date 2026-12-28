# METADATA
# title: Version requests
# description: What a mise config asks for, as the checks read it.
package mise.mise.request

# METADATA
# title: Unreadable request
# description: Why the version a tool asks for can't be read without running mise.
unreadable(tool) := "the version isn't a quoted string, which mise rejects" if {
	tool.unquoted
} else := "the version is a template, which only mise can resolve" if {
	contains(tool.request, "{{")
} else := "it has no version" if {
	trim_space(tool.request) == ""
}
