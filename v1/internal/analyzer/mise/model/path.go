package model

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

const ToolVersionsName = ".tool-versions"

const (
	configDir    = ".config"
	miseDir      = "mise"
	fragmentsDir = "conf.d"
)

var (
	ConfigPatterns = []string{
		"mise.toml", ".mise.toml", "mise.*.toml", ".mise.*.toml",
		"**/mise/config.toml", "**/mise/config.*.toml", "**/mise/conf.d/**/*.toml",
		"**/.mise/config.toml", "**/.mise/config.*.toml", "**/.mise/conf.d/**/*.toml",
	}
	LockfilePatterns = []string{"mise.lock", "mise.*.lock"}
)

var (
	miseFile   = regexp.MustCompile(`^\.?mise(?:\.([^.]+))?\.toml$`)
	configFile = regexp.MustCompile(`^config(?:\.([^.]+))?\.toml$`)
)

var byPrecedence = []string{
	".config/mise/conf.d/*.toml", ".config/mise/conf.d/*/mise.toml",
	".config/mise/config.toml", ".config/mise/mise.toml", ".config/mise.toml",
	".mise/conf.d/*.toml", ".mise/conf.d/*/mise.toml", ".mise/config.toml",
	"mise/conf.d/*.toml", "mise/conf.d/*/mise.toml", "mise/config.toml",
	"mise.toml", ".mise.toml",
}

type Location struct {
	Project     string
	Folder      string
	Environment string
}

func Locate(config string) (Location, bool) {
	folder, name := path.Split(config)
	folder = strings.TrimSuffix(folder, "/")
	if parent, ok := fragmentsParent(folder); ok {
		return Location{Project: owner(parent), Folder: parent}, strings.HasSuffix(name, ".toml")
	}
	if match := miseFile.FindStringSubmatch(name); match != nil {
		project := folder
		if base := path.Base(folder); base == configDir || base == miseDir && path.Base(Parent(folder)) == configDir {
			project = owner(folder)
		}
		return Location{Project: project, Folder: folder, Environment: match[1]}, true
	}
	if match := configFile.FindStringSubmatch(name); match != nil && isMiseDir(path.Base(folder)) {
		return Location{Project: owner(folder), Folder: folder, Environment: match[1]}, true
	}
	return Location{}, false
}

func (l Location) Precedence(config string) int {
	config = strings.TrimPrefix(strings.TrimPrefix(config, l.Project), "/")
	local := 0
	if IsLocal(config) && path.Base(path.Dir(config)) != fragmentsDir {
		config, local = strings.TrimSuffix(config, ".local.toml")+".toml", len(byPrecedence)
	}
	return local + slices.IndexFunc(byPrecedence, func(pattern string) bool {
		ok, err := path.Match(pattern, config)
		return ok && err == nil
	})
}

func (l Location) LockfileName() string {
	if l.Environment == "" {
		return "mise.lock"
	}
	return "mise." + l.Environment + ".lock"
}

func IsConfig(p string) bool {
	_, ok := Locate(p)
	return ok
}

func IsLocal(p string) bool {
	base, ok := strings.CutSuffix(p, ".local.toml")
	return ok && IsConfig(base+".toml")
}

func IsFile(p string) bool {
	return IsConfig(p) || IsLocal(p) || path.Base(p) == ToolVersionsName
}

func IsLockfile(p string) bool {
	return slices.ContainsFunc(LockfilePatterns, func(pattern string) bool {
		ok, err := path.Match(pattern, path.Base(p))
		return ok && err == nil
	})
}

func IsDir(name string) bool {
	return isMiseDir(name) || name == configDir || name == fragmentsDir
}

func isMiseDir(name string) bool {
	return name == miseDir || name == ".mise"
}

func fragmentsParent(folder string) (string, bool) {
	parts := strings.Split(folder, "/")
	for i, name := range parts[1:] {
		if name == fragmentsDir && isMiseDir(parts[i]) {
			return strings.Join(parts[:i+1], "/"), true
		}
	}
	return "", false
}

func owner(folder string) string {
	if path.Base(folder) == ".mise" {
		return Parent(folder)
	}
	if path.Base(folder) == miseDir {
		folder = Parent(folder)
	}
	if path.Base(folder) == configDir {
		folder = Parent(folder)
	}
	return folder
}

func FolderProject(dir string) string {
	if path.Base(dir) == fragmentsDir {
		dir = Parent(dir)
	}
	return owner(dir)
}

func Parent(folder string) string {
	if dir := path.Dir(folder); dir != "." {
		return dir
	}
	return ""
}

func Parents(project string) []string {
	folders := []string{project}
	for project != "" {
		project = Parent(project)
		folders = append(folders, project)
	}
	return folders
}
