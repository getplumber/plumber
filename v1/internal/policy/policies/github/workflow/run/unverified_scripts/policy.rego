# METADATA
# title: Scripts must not run code fetched without verification
# description: |
#   A script must not run what it fetches from the network, or an inline
#   base64 payload, through a shell without a checksum or signature check. A
#   fetch whose every target matches trusted_urls is left out, and so is a file
#   of the analyzed github.com repository at the commit that runs, or at any
#   other full commit: whoever could change it can already change the workflow.
#   Its command must hold nothing else that could name a target: known options
#   and literal https URLs only.
package github.workflow.run.unverified_scripts

import data.github.workflow.steps
import data.lib.scripts

# METADATA
# title: Unverified script
# entrypoint: true
# description: A script runs code fetched from the network without verification (GH-WORKFLOW-RUN-3).
deny contains {
	"code": "GH-WORKFLOW-RUN-3",
	"file": script.file,
	"line": steps.line(script, scripts.fetch_offset(text)),
	"job": script.job,
	"refs": scripts.sources(text, input.config.trusted_urls),
	"missing": script.missing,
	"message": $"{steps.subject(script)} runs a script fetched from the network: `{scripts.quoted(script.text)}`.",
} if {
	some script in input.scripts
	text := _without_own_files(script.text)
	scripts.unverified(text, input.config.trusted_urls)
}

_without_own_files(text) := regex.replace(text, _own_fetch, "cat$1") if {
	startswith(input.repository, "github.com/")
	not regex.match(`\bxargs\b|\bGITHUB_(?:REPOSITORY|SHA)=`, text)
} else := text

_own_fetch := $`\b(?:curl|wget){_options}{_own_argument}(?:{_own_argument}|{_options})*({_end})`

_end := `[ \t]*(?:\\\n[ \t]*)?(?:[\n|;&)]|$)`

_own_argument := $`[ \t]+(?:{_own_file}|"{_own_file}"|'{_own_file}')`

_options := $`(?:[ \t]+(?:{_flag}|{_setting}))*`

_flag := `-[fsSLqv]+|-q?O-?|--(?:fail|silent|show-error|location|quiet|compressed|tlsv1\.[23])`

_setting := concat("", [
	`--(?:retry|retry-delay|connect-timeout|max-time)[ \t=]+\d+|--proto[ \t=]+(?:=https|'=https')|`,
	`(?:-H|--header)[ \t=]*(?:"[^"\x60]*"|'[^']*')|(?:-[fsSL]*o|--output|2?>)[ \t]*[\w./-]+`,
])

_own_file := concat("", [
	$`(?i:https://(?:raw\.githubusercontent\.com/{_own}|github\.com/{_own}/(?:blob|raw))/`,
	`(?:[0-9a-f]{40}|\$\{\{\s*github\.sha\s*\}\}|\$GITHUB_SHA|\$\{GITHUB_SHA\})`,
	`(?:/\.?[\w@+=,~-][\w.@+=,~-]*)+(?:\?raw=true)?)`,
])

_own := $`(?:{_literal}|\$\{\{\s*github\.repository\s*\}\}|\$GITHUB_REPOSITORY|\$\{GITHUB_REPOSITORY\})`

_literal := replace(trim_prefix(input.repository, "github.com/"), ".", `\.`)
