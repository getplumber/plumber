// Package glob turns a glob on a name, such as a runner label, into a regular expression. For paths, use pathglob.
package glob

import (
	"cmp"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/pattern"
)

var (
	escapeOrClass = regexp.MustCompile(`(?s)\\.|(\[[!^]?)(\]?[^\]]*)\]`)
	classItem     = regexp.MustCompile(`(?s)(.)(?:(-)(.))?`)
)

func Regexp(glob string) (string, error) {
	expr, err := pattern.Regexp(escapeClasses(glob), pattern.EntireString)
	if err != nil {
		return "", err
	}
	if _, err := regexp.Compile(expr); err != nil {
		return "", err
	}
	return expr, nil
}

func escapeClasses(glob string) string {
	return escapeOrClass.ReplaceAllStringFunc(glob, func(token string) string {
		class := escapeOrClass.FindStringSubmatch(token)
		if class[1] == "" {
			return token
		}
		var all, kept strings.Builder
		for _, item := range classItem.FindAllStringSubmatch(class[2], -1) {
			escaped := escapeInClass(item[1]) + item[2] + escapeInClass(item[3])
			all.WriteString(escaped)
			if item[2] == "" || item[1] <= item[3] {
				kept.WriteString(escaped)
			}
		}
		return class[1] + cmp.Or(kept.String(), all.String()) + "]"
	})
}

func escapeInClass(char string) string {
	if strings.ContainsAny(char, `-\[]!^`) {
		return `\` + char
	}
	return char
}
