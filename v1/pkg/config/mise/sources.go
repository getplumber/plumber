package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Sources is the configuration of the check mise.sources: where tools are
// fetched from, through their backend, the settings that redirect fetching,
// and the tool options that change the download location.
type Sources struct {
	control.Toggle

	// Tools that may be installed, matched against the tool's full mise name,
	// globs allowed (ISSUE-1013).
	TrustedTools []string `json:"trusted_tools,omitzero"`

	// Download URLs mise.lock may record, globs allowed (ISSUE-1014). Absent
	// leaves the URLs unchecked; an empty list trusts none.
	TrustedRegistries *[]string `json:"trusted_registries,omitzero"`

	// URLs a url_replacements entry may send downloads to, globs allowed
	// (ISSUE-1015). Empty trusts none.
	TrustedReplacement []string `json:"trusted_replacement,omitzero"`

	// URLs a tool option (api_url, url, platforms.<p>.url, pip indexes) may
	// point at, globs allowed (ISSUE-1016). Empty trusts none.
	TrustedOptions []string `json:"trusted_options,omitzero"`
}

// defaultSources returns the sources check of the built-in default: off,
// since no list of trusted tools fits every repository.
func defaultSources() Sources {
	return Sources{}
}
