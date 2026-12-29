package capability

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	workspaceVariable = "$GITHUB_WORKSPACE"
	unknownFolder     = "$?"
)

type Command struct {
	Text   string   `json:"text"`
	Folder string   `json:"folder"`
	Script string   `json:"script"`
	Into   string   `json:"into"`
	Paths  []string `json:"paths"`
}

func Commands(text, folder string) (commands []Command, parsed bool) {
	c := caller{parser: syntax.NewParser(), folder: Folder(folder)}
	parsed = c.read(strings.ReplaceAll(text, "\r\n", "\n"))
	return c.commands, parsed
}

func Folder(name string) string {
	return within(".", name)
}

func within(folder, name string) string {
	name = strings.NewReplacer("${GITHUB_WORKSPACE}", workspaceVariable, "${RUNNER_TEMP}", "$RUNNER_TEMP").Replace(name)
	if rest, ok := strings.CutPrefix(name, workspaceVariable); ok && (rest == "" || rest[0] == '/') {
		return path.Clean("." + rest)
	}
	if name != "" && strings.ContainsRune("/$~", rune(name[0])) {
		return path.Clean(name)
	}
	return path.Join(folder, name)
}

func (c *caller) command(src string, args []*syntax.Word, text string) Command {
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = plain(src, a)
	}
	words = words[wrapped(words):]
	out := Command{Text: text, Folder: c.folder, Paths: []string{}}
	name, rest := path.Base(words[0]), words[1:]
	if name == "cd" {
		c.folder = moved(c.folder, rest)
		return out
	}
	if to, ok := option(rest, folderOptions[name]); ok {
		out.Folder = within(c.folder, to)
	}
	out.Into = c.folder
	if to, ok := option(rest, targetOptions[name]); ok {
		out.Into = within(c.folder, to)
	}
	if script := scriptOf(words); script != "" && !strings.HasPrefix(script, "<(") {
		out.Script = within(c.folder, script)
	}
	for _, word := range rest {
		if file(word) {
			out.Paths = append(out.Paths, within(c.folder, word))
		}
	}
	return out
}

func moved(folder string, args []string) string {
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--" })
	switch {
	case len(args) == 0:
		return "~"
	case strings.HasPrefix(args[0], "-"):
		return unknownFolder
	}
	return within(folder, args[0])
}

var (
	folderOptions = map[string][]string{
		"make": {"-C", "--directory"},
		"npm":  {"--prefix", "-C"},
		"pnpm": {"--dir", "-C", "--prefix"},
		"yarn": {"--cwd"},
	}
	targetOptions = map[string][]string{
		"gh":    {"-D", "--dir"},
		"unzip": {"-d"},
		"tar":   {"-C", "--directory"},
	}
	withValue = []string{"-r", "--require", "--import", "--loader", "--env-file", "-W", "-X", "-I"}
	inline    = []string{"-m", "-c", "-e", "-p", "--eval", "--print"}
	archives  = []string{".whl", ".tgz", ".gz", ".zip", ".tar", ".xz", ".bz2"}
)

var (
	shortGroup  = regexp.MustCompile(`^-[a-z]+$`)
	inlineGroup = regexp.MustCompile(`^-[a-z]*e$`)
)

func option(args, names []string) (string, bool) {
	for i, a := range args {
		for _, name := range names {
			if a == name && i+1 < len(args) {
				return args[i+1], true
			}
			if value, ok := strings.CutPrefix(a, name+"="); ok {
				return value, true
			}
			if value, ok := strings.CutPrefix(a, name); ok && len(name) == 2 && value != "" {
				return value, true
			}
		}
	}
	return "", false
}

func wrapped(words []string) int {
	i, inside := 0, false
	for i < len(words)-1 {
		switch w := words[i]; {
		case w == "timeout":
			i++
			inside = true
		case slices.Contains([]string{"sudo", "env", "exec", "nohup", "time", "xvfb-run"}, w):
			inside = true
		case isAssignment(w), inside && strings.HasPrefix(w, "-"):
		default:
			return i
		}
		i++
	}
	return min(i, len(words)-1)
}

func scriptOf(words []string) string {
	name, args := path.Base(words[0]), words[1:]
	switch name {
	case "sh", "bash", "zsh":
		operand, isInline, ok := shellArgs(args)
		if !ok || isInline || slices.ContainsFunc(args, fromInput) {
			return ""
		}
		return operand
	case "python", "python3", "node", "ruby", "perl", "php", "source", ".":
		return operand(args)
	case "java":
		jar, _ := option(args, []string{"-jar"})
		return jar
	case "deno", "bun":
		if len(args) > 0 && args[0] == "run" {
			args = args[1:]
		}
		if script := operand(args); file(script) || path.Ext(script) != "" {
			return script
		}
		return ""
	}
	if strings.Contains(words[0], "/") {
		return words[0]
	}
	return ""
}

func fromInput(arg string) bool {
	return shortGroup.MatchString(arg) && strings.Contains(arg, "s")
}

func operand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case slices.Contains(inline, a), inlineGroup.MatchString(a):
			return ""
		case slices.Contains(withValue, a):
			i++
		case !strings.HasPrefix(a, "-"):
			return a
		}
	}
	return ""
}

func file(word string) bool {
	if strings.HasPrefix(word, "-") || strings.HasPrefix(word, "@") || strings.Contains(word, "://") {
		return false
	}
	return word == "." || strings.Contains(word, "/") || slices.Contains(archives, path.Ext(word))
}

func plain(src string, w *syntax.Word) string {
	var b strings.Builder
	var write func(parts []syntax.WordPart)
	write = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				write(p.Parts)
			case *syntax.ParamExp:
				b.WriteString("$" + p.Param.Value)
			default:
				b.WriteString(src[p.Pos().Offset():p.End().Offset()])
			}
		}
	}
	write(w.Parts)
	return b.String()
}
