# METADATA
# title: Pairing with a lockfile
# description: Whether the tools of a config have to be in its lockfile.
package mise.pairing

# METADATA
# title: Settings that turn lockfiles off
# description: |
#   The configs that set `lockfile = false`, among those whose setting applies.
#   One is enough: configs of the same folder that disagree count as off.
turned_off(settings) := [by |
	some by in settings
	by.lockfile == false
]

# METADATA
# title: Config judged against its lockfile
# description: |
#   True when the config keeps lockfiles on and its lockfile is known. Local
#   configs belong to one person, so their tools aren't judged: committing one
#   is the finding.
judged(config) if {
	not config.local
	turned_off(config.settings) == []
	config.lockfile.known
}
