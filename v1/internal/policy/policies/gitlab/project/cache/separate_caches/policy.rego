# METADATA
# title: The project must keep the caches of protected branches apart
# description: |
#   The project's CI/CD settings must keep separate caches for protected
#   branches. Without it, every branch reads and writes the same caches.
package gitlab.project.cache.separate_caches

# METADATA
# title: Shared caches
# entrypoint: true
# description: The project shares its caches between protected and unprotected branches (GL-PROJECT-CACHE-1).
deny contains {
	"code": "GL-PROJECT-CACHE-1",
	"file": "",
	"line": 0,
	"refs": ["ci_separated_caches"],
	"message": concat(" ", [
		"The project doesn't keep separate caches for protected branches,",
		"so any branch can write the caches they restore.",
	]),
} if {
	input.settings.ci_separated_caches == false
}
