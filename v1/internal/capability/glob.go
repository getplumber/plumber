package capability

import (
	"regexp"

	"mvdan.cc/sh/v3/pattern"
)

func Regexp(glob string) (string, error) {
	expr, err := pattern.Regexp(glob, pattern.EntireString)
	if err != nil {
		return "", err
	}
	if _, err := regexp.Compile(expr); err != nil {
		return "", err
	}
	return expr, nil
}
