package model

import (
	"path"
	"regexp"
	"strings"
)

var ConfigPatterns = []string{
	"mise.toml", ".mise.toml", "mise.*.toml", ".mise.*.toml",
	"**/mise/config.toml", "**/mise/config.*.toml", "**/mise/conf.d/**/*.toml",
	"**/.mise/config.toml", "**/.mise/config.*.toml", "**/.mise/conf.d/**/*.toml",
}

var (
	miseFile   = regexp.MustCompile(`^\.?mise(\.[^.]+)?\.toml$`)
	configFile = regexp.MustCompile(`^config(\.[^.]+)?\.toml$`)
)

func IsConfig(p string) bool {
	dir, name := path.Split(p)
	parents := strings.Split(strings.TrimSuffix(dir, "/"), "/")
	if inFragments(parents) {
		return strings.HasSuffix(name, ".toml")
	}
	return miseFile.MatchString(name) || configFile.MatchString(name) && isMiseDir(parents[len(parents)-1])
}

func IsLocal(p string) bool {
	return strings.HasSuffix(p, ".local.toml")
}

func IsDir(name string) bool {
	return isMiseDir(name) || name == ".config" || name == "conf.d"
}

func inFragments(parents []string) bool {
	for i, name := range parents[1:] {
		if name == "conf.d" && isMiseDir(parents[i]) {
			return true
		}
	}
	return false
}

func isMiseDir(name string) bool {
	return name == "mise" || name == ".mise"
}
