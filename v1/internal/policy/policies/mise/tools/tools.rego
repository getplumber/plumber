# METADATA
# title: Tools of the configs
# description: The tools a policy judges, once the exempted ones are left out.
package mise.tools

import data.mise.exempt

# METADATA
# title: Judged tools
# description: The tools that aren't exempted, with their config.
judged contains [config, tool] if {
	some config in input.configs
	not exempt.path(input.config.exempt_paths, config.path)
	some tool in config.tools
	not exempt.tool(input.config.exempt_packages, tool.name)
}
