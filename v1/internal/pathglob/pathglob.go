// Package pathglob matches repository paths with globs, the same way for the clone and the analyzers.
package pathglob

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gobwas/glob"
)

var anyFolders = regexp.MustCompile(`(^|/)\*\*/`)

func Expand(pattern string) string {
	return anyFolders.ReplaceAllString(pattern, "$1{**/,}")
}

func Compile(pattern string) (*glob.Pattern, error) {
	return glob.Compile(Expand(pattern), '/')
}

var (
	wildcard = regexp.MustCompile(`^(?:[^\\*?\[{]|\\.)*[*?\[{]`)
	escaped  = regexp.MustCompile(`\\(.)`)
)

func Split(pattern string) (folder, rest string) {
	parts := strings.Split(pattern, "/")
	at := slices.IndexFunc(parts, wildcard.MatchString)
	if at < 0 {
		at = len(parts)
	}
	return escaped.ReplaceAllString(strings.Join(parts[:at], "/"), "$1"), strings.Join(parts[at:], "/")
}

func Join(folder, rest string) string {
	return path.Join(glob.QuoteMeta(folder), rest)
}

func Below(pattern string) []string {
	if pattern == "." {
		return []string{"**"}
	}
	pattern = Expand(pattern)
	return []string{pattern, pattern + "/**"}
}
