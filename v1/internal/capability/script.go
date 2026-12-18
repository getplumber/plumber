package capability

import (
	"path"
	"strings"
)

func Lines(entries []string) []string {
	var out []string
	for _, e := range entries {
		for l := range strings.SplitSeq(e, "\n") {
			if l = strings.TrimSpace(stripComment(l)); l != "" {
				out = append(out, l)
			}
		}
	}
	return out
}

func stripComment(line string) string {
	var quote byte
	for i := range len(line) {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || wordBoundary(line[i-1])):
			return line[:i]
		}
	}
	return line
}

func wordBoundary(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\v', '\f', ';', '&', '|', '(', ')':
		return true
	}
	return false
}

func splitSegments(entry string) []string {
	var segs []string
	for line := range strings.SplitSeq(entry, "\n") {
		line = stripComment(line)
		var quote byte
		start := 0
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '&' && i+1 < len(line) && line[i+1] == '&', c == '|' && i+1 < len(line) && line[i+1] == '|':
				segs = append(segs, line[start:i])
				i++
				start = i + 1
			case c == ';' || c == '|':
				segs = append(segs, line[start:i])
				start = i + 1
			}
		}
		segs = append(segs, line[start:])
	}
	return segs
}

var containerRunBoolFlags = map[string]bool{
	"--rm": true, "-d": true, "--detach": true, "-i": true, "--interactive": true, "-t": true, "--tty": true,
	"--privileged": true, "--init": true, "--no-healthcheck": true, "--read-only": true, "--sig-proxy": true,
	"-P": true, "--publish-all": true, "-q": true, "--quiet": true, "--oom-kill-disable": true, "--help": true,
	"--": true,
}

func ContainerRunImage(line string) (string, bool) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		switch path.Base(strings.TrimLeft(fields[i], `"'`)) {
		case "docker", "podman", "nerdctl":
			if fields[i+1] != "run" {
				continue
			}
			args := fields[i+2:]
			for k := 0; k < len(args); k++ {
				f := args[k]
				if !strings.HasPrefix(f, "-") {
					if img := strings.Trim(f, `"'`); img != "" {
						return img, true
					}
					return "", false
				}
				if !strings.Contains(f, "=") && !containerRunBoolFlags[f] && !combinedDITFlag(f) {
					k++
				}
			}
			return "", false
		}
	}
	return "", false
}

func combinedDITFlag(f string) bool {
	if len(f) < 2 || f[0] != '-' || f[1] == '-' {
		return false
	}
	for _, c := range f[1:] {
		if c != 'd' && c != 'i' && c != 't' {
			return false
		}
	}
	return true
}

const (
	maxCdSegments = 16
	maxCdDirBytes = 1024
)

func WrapperPaths(entry string) []string {
	var out []string
	dir := ""
	cds := 0
	for _, seg := range splitSegments(entry) {
		fields := strings.Fields(seg)
		if len(fields) > 0 && fields[0] == "cd" {
			cds++
			if len(fields) != 2 || !safeRelative(fields[1]) || cds > maxCdSegments || len(dir)+1+len(fields[1]) > maxCdDirBytes {
				return out
			}
			dir = path.Join(dir, fields[1])
			continue
		}
		if rel, ok := segmentWrapperPath(fields); ok {
			out = append(out, path.Join(dir, rel))
		}
	}
	return out
}

func safeRelative(p string) bool {
	return !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") && !strings.HasPrefix(p, "-") &&
		!strings.Contains(p, "..") && !strings.ContainsAny(p, "$\"'`")
}

func segmentWrapperPath(fields []string) (string, bool) {
	for len(fields) > 0 && isAssignment(fields[0]) {
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return "", false
	}
	candidate := fields[0]
	switch candidate {
	case "sh", "bash", "source", ".":
		launched, ok := launchedScript(fields[1:])
		if !ok {
			return "", false
		}
		candidate = launched
	}
	if !strings.HasSuffix(candidate, ".sh") && !strings.HasSuffix(candidate, ".bash") {
		return "", false
	}
	if strings.HasPrefix(candidate, "/") || strings.Contains(candidate, "..") || strings.ContainsAny(candidate, "$\"'") {
		return "", false
	}
	return strings.TrimPrefix(candidate, "./"), true
}

func launchedScript(args []string) (string, bool) {
	i := 0
	for i < len(args) {
		f := args[i]
		if f == "--" {
			i++
			break
		}
		if f == "-o" || f == "+o" {
			i += 2
			continue
		}
		if !strings.HasPrefix(f, "-") {
			break
		}
		if strings.ContainsRune(f[1:], 'c') {
			return "", false
		}
		i++
		if strings.HasSuffix(f, "o") {
			i++
		}
	}
	if i >= len(args) {
		return "", false
	}
	return args[i], true
}

func isAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	for _, r := range word[:eq] {
		if !isNameRune(r) {
			return false
		}
	}
	return true
}

func isNameRune(r rune) bool {
	return r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
}

var dockerHubAliases = map[string]bool{"index.docker.io": true, "registry-1.docker.io": true, "registry.hub.docker.com": true}

func ImageKey(ref string) string {
	registry, name := "docker.io", ref
	if i := strings.IndexByte(ref, '/'); i > 0 {
		if host := ref[:i]; strings.ContainsAny(host, ".:") || host == "localhost" {
			registry, name = host, ref[i+1:]
		}
	}
	if dockerHubAliases[registry] {
		registry = "docker.io"
	}
	if i := strings.IndexAny(name, ":@"); i >= 0 {
		name = name[:i]
	}
	return registry + "/" + name
}
