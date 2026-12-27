package model

import (
	"cmp"
	"regexp"
	"strings"

	goversion "github.com/hashicorp/go-version"
)

const (
	versionParts = 4
	unboundPart  = 999999
)

var (
	commitSHA   = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	constraint  = regexp.MustCompile(`^\s*(<=|>=|<|>|=|)\s*([^\s<>=!~]+)\s*$`)
	movingMajor = regexp.MustCompile(`^v?\d+(\.\d+)?$`)
)

type Version []any

type Span struct {
	Low  Version `json:"low"`
	High Version `json:"high"`
}

type Bound struct {
	Operator string  `json:"operator"`
	Version  Version `json:"version"`
}

func IsCommitSHA(ref string) bool {
	return commitSHA.MatchString(ref)
}

func parseTag(tag string) (*goversion.Version, bool) {
	v, err := goversion.NewVersion(strings.TrimPrefix(tag, "v"))
	return v, err == nil
}

func comparableVersion(v *goversion.Version) Version {
	out := make(Version, 0, versionParts+2)
	segments := v.Segments64()
	for i := range versionParts {
		if i < len(segments) {
			out = append(out, segments[i])
		} else {
			out = append(out, int64(0))
		}
	}
	if v.Prerelease() != "" {
		return append(out, 0, v.Prerelease())
	}
	return append(out, 1, "")
}

func TagVersions(tag string) *Span {
	v, ok := parseTag(tag)
	if !ok {
		return nil
	}
	span := &Span{Low: comparableVersion(v), High: comparableVersion(v)}
	if movingMajor.MatchString(tag) {
		for i := strings.Count(tag, ".") + 1; i < versionParts-1; i++ {
			span.High[i] = int64(unboundPart)
		}
	}
	return span
}

func Bounds(versionRange string) (bounds []Bound, ok bool) {
	bounds = []Bound{}
	if strings.TrimSpace(versionRange) == "" {
		return bounds, true
	}
	for part := range strings.SplitSeq(versionRange, ",") {
		m := constraint.FindStringSubmatch(part)
		if m == nil {
			return []Bound{}, false
		}
		v, err := goversion.NewVersion(m[2])
		if err != nil {
			return []Bound{}, false
		}
		bounds = append(bounds, Bound{Operator: cmp.Or(m[1], "="), Version: comparableVersion(v)})
	}
	return bounds, true
}

func IsRelease(tag string) bool {
	v, ok := parseTag(tag)
	return ok && v.Prerelease() == "" && !movingMajor.MatchString(tag)
}

func MoreSpecificTag(a, b string) string {
	va, okA := parseTag(a)
	vb, okB := parseTag(b)
	switch {
	case !okA && !okB:
		return cmp.Or(a, b)
	case !okB:
		return a
	case !okA:
		return b
	}
	if (va.Prerelease() == "") != (vb.Prerelease() == "") {
		if va.Prerelease() == "" {
			return a
		}
		return b
	}
	if cmp.Or(cmp.Compare(strings.Count(a, "."), strings.Count(b, ".")), va.Compare(vb)) < 0 {
		return b
	}
	return a
}
