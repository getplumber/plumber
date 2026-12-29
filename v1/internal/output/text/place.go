package text

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
)

const (
	settings  = "settings"
	elsewhere = "this file is in another repository: ask its owner to fix it, or stop importing it"
)

var importedFile = regexp.MustCompile(`^https?://[^/]+/(.+?)/(?:-/)?(?:blob|raw)/([^/]+)/(.+)$`)

func isElsewhere(file string) bool { return strings.Contains(file, "://") }

func fileName(file string) string {
	short := importedFile.FindStringSubmatch(file)
	if short == nil {
		return printable(cmp.Or(file, settings))
	}
	return printable(fmt.Sprintf("%s@%s:%s", short[1], ShortRef(short[2]), short[3]))
}

func ShortRef(ref string) string {
	const full, short = 40, 7
	if len(ref) == full && strings.Trim(ref, "0123456789abcdef") == "" {
		return ref[:short]
	}
	return ref
}
