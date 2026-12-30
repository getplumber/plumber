package text

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/git"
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
	return printable(fmt.Sprintf("%s@%s:%s", short[1], git.ShortRef(short[2]), short[3]))
}
