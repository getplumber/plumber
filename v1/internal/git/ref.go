package git

import "strings"

func ShortRef(ref string) string {
	const full, short = 40, 7
	if len(ref) == full && strings.Trim(ref, "0123456789abcdef") == "" {
		return ref[:short]
	}
	return ref
}
