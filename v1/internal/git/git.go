package git

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrNotClone = errors.New("not a git clone")
	ErrNoOrigin = errors.New("no origin remote")
	ErrNoCommit = errors.New("no commit")
)

const maxSymrefDepth = 5

type Repo struct {
	root, gitDir, commonDir string
}

func Open(dir string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
	}
	for d := abs; ; d = filepath.Dir(d) {
		gitDir, err := gitDirAt(d)
		if err != nil {
			return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
		}
		if gitDir != "" {
			commonDir, err := commonDirOf(gitDir)
			if err != nil {
				return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
			}
			return &Repo{root: d, gitDir: gitDir, commonDir: commonDir}, nil
		}
		if filepath.Dir(d) == d {
			return nil, ErrNotClone
		}
	}
}

func gitDirAt(dir string) (string, error) {
	dotGit := filepath.Join(dir, ".git")
	info, err := os.Stat(dotGit)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return dotGit, nil
	}
	data, err := os.ReadFile(dotGit) //nolint:gosec // the .git file of the clone being opened
	if err != nil {
		return "", err
	}
	path, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	path = strings.TrimSpace(path)
	if !ok || path == "" {
		return "", fmt.Errorf("%s doesn't start with %q", dotGit, "gitdir:")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	info, err = os.Stat(path) //nolint:gosec // the .git file names the clone's git dir, wherever it is
	if err != nil {
		return "", fmt.Errorf("the git dir named in %s: %w", dotGit, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("the git dir named in %s isn't a directory", dotGit)
	}
	return path, nil
}

func commonDirOf(gitDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(gitDir, "commondir")) //nolint:gosec // a file of the clone's git dir
	if errors.Is(err, fs.ErrNotExist) {
		return gitDir, nil
	}
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(string(data))
	if !filepath.IsAbs(path) {
		path = filepath.Join(gitDir, path)
	}
	return path, nil
}

func (r *Repo) Root() string {
	return r.root
}

func (r *Repo) Origin() (string, error) {
	data, err := os.ReadFile(filepath.Join(r.commonDir, "config"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoOrigin
	}
	if err != nil {
		return "", fmt.Errorf("read the origin remote: %w", err)
	}
	url, ok := configValue(data, "remote", "origin", "url")
	if !ok || url == "" {
		return "", ErrNoOrigin
	}
	return url, nil
}

func configValue(data []byte, section, subsection, key string) (string, bool) {
	inSection := false
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if header, ok := strings.CutPrefix(line, "["); ok {
			name, rest, found := strings.Cut(header, "]")
			if !found {
				inSection = false
				continue
			}
			sec, sub := sectionName(name)
			inSection = strings.EqualFold(sec, section) && sub == subsection
			line = strings.TrimSpace(rest)
		}
		if !inSection || line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		name, value, _ := strings.Cut(line, "=")
		if strings.EqualFold(strings.TrimSpace(name), key) {
			return configString(value), true
		}
	}
	return "", false
}

func sectionName(header string) (name, subsection string) {
	header = strings.TrimSpace(header)
	if before, after, ok := strings.Cut(header, " "); ok {
		after = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(after), `"`), `"`)
		return before, strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(after)
	}
	if before, after, ok := strings.Cut(header, "."); ok {
		return before, strings.ToLower(after)
	}
	return header, ""
}

func configString(raw string) string {
	var b strings.Builder
	quoted := false
	keep := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\\' && i+1 < len(raw):
			i++
			b.WriteByte(unescape(raw[i]))
			keep = b.Len()
		case c == '"':
			quoted = !quoted
			keep = b.Len()
		case !quoted && (c == '#' || c == ';'):
			return b.String()[:keep]
		case !quoted && (c == ' ' || c == '\t'):
			if b.Len() > 0 {
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
			keep = b.Len()
		}
	}
	return b.String()[:keep]
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'b':
		return '\b'
	}
	return c
}

func (r *Repo) Head() (string, error) {
	name := "HEAD"
	for range maxSymrefDepth {
		value, err := r.readRef(name)
		if err != nil {
			return "", err
		}
		target, ok := strings.CutPrefix(value, "ref:")
		if !ok {
			if !isHash(value) {
				return "", fmt.Errorf("read HEAD: %s holds %q, not a commit", name, value)
			}
			return value, nil
		}
		name = strings.TrimSpace(target)
		if name == "refs/heads/.invalid" {
			return "", errors.New("read HEAD: the clone keeps its refs in a reftable, which plumber doesn't read")
		}
	}
	return "", fmt.Errorf("read HEAD: more than %d symbolic refs", maxSymrefDepth)
}

func (r *Repo) readRef(name string) (string, error) {
	for _, dir := range []string{r.gitDir, r.commonDir} {
		data, err := readInRoot(dir, name)
		if err == nil {
			return strings.TrimSpace(string(data)), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("read HEAD: %w", err)
		}
	}
	data, err := os.ReadFile(filepath.Join(r.commonDir, "packed-refs"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoCommit
	}
	if err != nil {
		return "", fmt.Errorf("read HEAD: %w", err)
	}
	for line := range strings.Lines(string(data)) {
		if line == "" || line[0] == '#' || line[0] == '^' {
			continue
		}
		hash, ref, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && ref == name {
			return hash, nil
		}
	}
	return "", ErrNoCommit
}

func isHash(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

func readInRoot(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	data, err := root.ReadFile(filepath.FromSlash(name))
	return data, errors.Join(err, root.Close())
}
