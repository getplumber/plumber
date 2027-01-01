package model

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	CheckoutAction     = "actions/checkout"
	githubScriptAction = "actions/github-script"
)

type Reference struct {
	Owner string
	Repo  string
	Path  string
	Ref   string
}

func (r Reference) Own() bool {
	return r.Owner == ""
}

func (r Reference) Name() string {
	if r.Own() {
		return "./" + r.Path
	}
	return r.Owner + "/" + path.Join(r.Repo, r.Path)
}

func (r Reference) String() string {
	if r.Own() {
		return r.Name()
	}
	return r.Name() + "@" + r.Ref
}

func (r Reference) Key() string {
	return FoldName(r.Name()) + "@" + r.Ref
}

func NamesRepository(uses string) bool {
	return !slices.ContainsFunc([]string{"./", "/", "$/", DockerPrefix}, func(prefix string) bool { return strings.HasPrefix(uses, prefix) })
}

func FoldName(name string) string {
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 2 || parts[0] == "." {
		return name
	}
	parts[0], parts[1] = strings.ToLower(parts[0]), strings.ToLower(parts[1])
	return strings.Join(parts, "/")
}

func (r Reference) in(p string) (Reference, bool) {
	r.Path = path.Clean(p)
	ok := fs.ValidPath(r.Path)
	if r.Path == "." {
		r.Path = ""
	}
	return r, ok
}

func ActionReference(uses string, from Reference) (Reference, bool) {
	if dir, ok := strings.CutPrefix(uses, "./"); ok {
		return Reference{}.in(dir)
	}
	if dir, ok := strings.CutPrefix(uses, "$/"); ok {
		return from.in(dir)
	}
	return remote(uses)
}

func IsWorkflowFile(name string) bool {
	ext := path.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

func WorkflowReference(uses string, from Reference) (Reference, bool) {
	ref, ok := workflowPath(uses, from)
	return ref, ok && IsWorkflowFile(ref.Path)
}

func workflowPath(uses string, from Reference) (Reference, bool) {
	for _, prefix := range []string{"./", "$/"} {
		if file, ok := strings.CutPrefix(uses, prefix); ok {
			return from.in(file)
		}
	}
	return remote(uses)
}

func SplitUses(uses string) (owner, repo, dir, ref string) {
	name, ref, _ := strings.Cut(uses, "@")
	owner, rest, _ := strings.Cut(name, "/")
	repo, dir, _ = strings.Cut(rest, "/")
	return owner, repo, dir, ref
}

var repositoryName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func remote(uses string) (Reference, bool) {
	if strings.HasPrefix(uses, DockerPrefix) {
		return Reference{}, false
	}
	owner, repo, p, ref := SplitUses(uses)
	if !repositoryName.MatchString(owner) || !repositoryName.MatchString(repo) || !validRef(ref) {
		return Reference{}, false
	}
	return Reference{Owner: owner, Repo: repo, Ref: ref}.in(p)
}

func validRef(ref string) bool {
	return ref != "" && ref != "@" && !strings.Contains(ref, "..") && !strings.Contains(ref, "@{") &&
		!strings.ContainsAny(ref, `:^~?*[\`) && !strings.ContainsFunc(ref, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}
