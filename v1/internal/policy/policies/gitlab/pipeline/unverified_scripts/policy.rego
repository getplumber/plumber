# METADATA
# title: Scripts must not run code fetched without verification
# description: |
#   A script must not run what it fetches from the network, or an inline
#   base64 payload, through a shell without a checksum or signature check:
#   curl piped to bash, a download then executed, a shell reading a process
#   or command substitution of a fetch. A fetch whose every target matches
#   trusted_urls is left out.
package gitlab.pipeline.unverified_scripts

import data.lib.scripts

# METADATA
# title: Unverified script
# entrypoint: true
# description: A script runs code fetched from the network without verification (ISSUE-411).
deny contains {
	"code": "ISSUE-411",
	"file": script.file,
	"line": script.line + scripts.fetch_offset(script.text),
	"job": job.name,
	"message": sprintf("Job `%s` runs a script fetched from the network: `%s`.", [job.name, scripts.quoted(script.text)]),
} if {
	some job in input.ci.jobs
	some script in object.get(job, "scripts", [])
	scripts.unverified(script.text, object.get(input.config, "trusted_urls", []))
}
