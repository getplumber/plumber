package protection

import "strings"

const special = `*?[{\^$`

func Wildcard(pattern string) bool {
	return strings.ContainsAny(pattern, special)
}
