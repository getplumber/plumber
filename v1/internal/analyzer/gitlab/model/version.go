package model

import (
	"regexp"
	"slices"
	"strings"

	goversion "github.com/hashicorp/go-version"
)

const latestVersion = "~latest"

var shortVersion = regexp.MustCompile(`^\d+(\.\d+)?$`)

func PartialVersion(ref string) bool {
	return ref == latestVersion || shortVersion.MatchString(ref)
}

func ResolvePartial(versions []string, partial string) string {
	return newest(slices.DeleteFunc(slices.Clone(versions), func(v string) bool {
		return preRelease(v) || partial != latestVersion && !strings.HasPrefix(v, partial+".")
	}))
}

func NewestVersion(versions []string) string {
	if stable := slices.DeleteFunc(slices.Clone(versions), preRelease); len(stable) > 0 {
		return newest(stable)
	}
	return newest(versions)
}

func OlderVersion(version, latest string) bool {
	v, errV := goversion.NewVersion(version)
	l, errL := goversion.NewVersion(latest)
	if errV != nil || errL != nil {
		return version != latest
	}
	return v.LessThan(l)
}

func newest(versions []string) string {
	if len(versions) == 0 {
		return ""
	}
	return slices.MaxFunc(versions, compareVersions)
}

func compareVersions(a, b string) int {
	va, errA := goversion.NewVersion(a)
	vb, errB := goversion.NewVersion(b)
	if errA == nil && errB == nil {
		return va.Compare(vb)
	}
	return strings.Compare(a, b)
}

func preRelease(version string) bool {
	v, err := goversion.NewVersion(version)
	return err == nil && v.Prerelease() != ""
}
