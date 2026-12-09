package main

// notes returns why each entry of v1's default differs from the old default
// or is new, keyed by the entry's v1 key. An entry that changes or appears
// needs a note here, and a note whose entry no longer differs must go:
// render fails on both.
func notes() map[string]string {
	return map[string]string{
		"version": "v1's file has a new shape: every key is snake_case and a control sits at its path, " +
			"with no `controls:` level. Version 3.0 names that shape, so a 2.0 file has keys v1 " +
			"doesn't know, and `config migrate` can tell which shape it reads.",
		"github.actions.must_come_from_authorized_sources":         includePlumberDefaults,
		"gitlab.container.image_must_come_from_authorized_sources": includePlumberDefaults,
		"analyze": "New in v1: the `analyze` options that say what a run checks or how strict it is " +
			"(project-structure.md, Configuration). The values are the defaults of the old CLI's flags. " +
			"The zero ones are left out: `resolve_depth` 0, `sanity` and `fail_warnings` off. " +
			"`min_score` has no default.",
	}
}

// includePlumberDefaults is the note of the two controls whose default gained
// include_plumber_defaults.
const includePlumberDefaults = "v1 writes `include_plumber_defaults: true`, the value the old CLI used when the key is absent. " +
	"v0 left it out of its default and applied true in code; v1 has no such rule, so the default states it."
