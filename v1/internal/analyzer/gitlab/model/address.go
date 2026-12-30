package model

import "strings"

func HasDotSegment(address string) bool {
	for _, encoded := range []string{"%2e", "%2f", "%5c", `\`} {
		if strings.Contains(address, encoded) {
			return true
		}
	}
	for segment := range strings.SplitSeq(address, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}
