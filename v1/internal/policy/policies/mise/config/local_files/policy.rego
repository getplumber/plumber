# METADATA
# title: No local config may be committed
# description: |
#   A mise local config belongs to one person. Once committed, every clone and
#   CI run loads it.
package mise.config.local_files

import data.mise.exempt

# METADATA
# title: Local config committed
# entrypoint: true
# description: A config meant for one person is committed (MISE-CONFIG-2).
deny contains {
	"code": "MISE-CONFIG-2",
	"file": path,
	"line": 0,
	"message": $"`{path}` is a mise local config, and it's committed: every clone and CI run loads it.",
} if {
	some path in input.local_configs
	not exempt.path(input.config.exempt_paths, path)
}
