# METADATA
# title: Scripts must not run code fetched without verification
# description: |
#   A script must not run what it fetches from the network, or an inline
#   base64 payload, through a shell without a checksum or signature check:
#   curl piped to bash, a download then executed, a shell reading a process
#   or command substitution of a fetch. A fetch whose every target matches
#   trusted_urls is left out.
package gitlab.ci.script.unverified_scripts

import data.lib.scripts

# METADATA
# title: Unverified script
# entrypoint: true
# description: A script runs code fetched from the network without verification (GL-CI-SCRIPT-2).
deny contains {
	"code": "GL-CI-SCRIPT-2",
	"file": script.file,
	"line": script.line + scripts.fetch_offset(script.text),
	"job": script.job,
	"refs": scripts.sources(script.text, input.config.trusted_urls),
	"message": $"Job `{script.job}` runs a script fetched from the network: `{scripts.quoted(script.text)}`.",
} if {
	some script in input.scripts
	scripts.unverified(script.text, input.config.trusted_urls)
}
