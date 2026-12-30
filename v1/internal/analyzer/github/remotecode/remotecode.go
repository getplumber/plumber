// Package remotecode finds where a text downloads or decodes code to run, or links to a remote script.
package remotecode

import (
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
)

const (
	Decoded = "decoded"
	Piped   = "piped"
	Script  = "script"
	Saved   = "saved"

	maxText   = 120
	maxAround = 300

	maxCommand  = 2000
	maxCommands = 200
)

type Command struct {
	How     string   `json:"how"`
	Text    string   `json:"text"`
	Command string   `json:"command"`
	Script  string   `json:"script"`
	Around  string   `json:"around"`
	Missing string   `json:"missing"`
	Refs    []string `json:"refs"`
	File    string   `json:"file"`
	Line    int      `json:"line"`
}

const (
	contentHost = `(?:raw\.githubusercontent\.com/[^/\s"']+/[^/\s"']+|github\.com/[^/\s"']+/[^/\s"']+/raw|gist\.githubusercontent\.com/[^/\s"']+/[^/\s"']+)`
	contentRef  = `/(?:refs/heads/)?([^/\s"'),;>]+)/`
	pathChars   = `[^\s"'),;>]*`
	interpreter = `(?:(?:ba|z|da)?sh|python[0-9.]*|ruby|perl|pwsh|node)`
	fetch       = `(?:curl|wget)[ \t"'$]`
	sudo        = `(?:sudo\s+(?:-\S+\s+)*)?`
	looksFor    = `(?:command\s+-v|which|type|hash)\s+(?:-\S+\s+)*([\w.-]+)`
	intoRunner  = `\|\s*` + sudo + `(?:/\S*/)?` + interpreter + `\b`
)

var (
	stepStart   = regexp.MustCompile(`(?m)^[ \t]*-[ \t]`)
	contentURL  = regexp.MustCompile(contentHost + contentRef)
	scriptURL   = regexp.MustCompile(contentHost + contentRef + pathChars + `\.(?:sh|bash|zsh|py|pl|rb|ps1)\b`)
	fetchPiped  = regexp.MustCompile(fetch + `[^\n|]*` + intoRunner)
	fetchInline = regexp.MustCompile(`(?:` + interpreter + `(?:[ \t]+-\S+)*|\b(?:source|eval)|(?:^|[\s;&])\.)[ \t]+["']?(?:\$\(|<\(|` + "`" + `)` + fetch + `[^\n)` + "`" + `]*`)
	fetchSaved  = regexp.MustCompile(`(?s)(` + fetch + `[^\n]*` + contentHost + contentRef + `[^\n]*).{0,400}?(?:\n|;|&&|\|)[ \t]*` +
		sudo + `(?:` + interpreter + `\b[ \t]+\S|source[ \t]+\S|\./\S|chmod[ \t]+\+x)`)
	savesFile = regexp.MustCompile(`^wget|\s-[A-Za-z]*[oO]|\s--(?:output|remote-name)|[^-=0-9&]>[^&]`)

	pipedRun    = regexp.MustCompile(intoRunner)
	decodedPipe = regexp.MustCompile(`(?:(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:base64|enc)\b[^\n]*-d|xxd\s+-r)[^\n|]*|\brev(?:(?:[ \t]|<<<)[^\n|]*|\)[ \t]+)?)` +
		intoRunner)
	localScript = regexp.MustCompile(`^` + intoRunner + `[ \t]+((?:-\S+[ \t]+)*)([^\s|]+\.(?:sh|bash|py|rb|pl|js))\b`)
	readsStdin  = regexp.MustCompile(`(?:^|\s)-[a-z]*s`)
	decodedEval = regexp.MustCompile(`(?:eval|new\s+Function|child_process[^\n]{0,40}exec)\s*\(?[^)\n]{0,40}` +
		`(?:atob\s*\(|Buffer\.from\s*\([^)]*['"]base64|base64\s+(?:-d|--decode))` +
		`|\beval\b[^\n]{0,20}\$\([^\n]*(?:base64\s+(?:-d|--decode)|xxd\s+-r)`)

	onlyWithout = regexp.MustCompile(`(?s)^.*\bif\s+!\s+` + looksFor + `(.*)$`)
	orElse      = regexp.MustCompile(looksFor + `[^\n;|]*\|\|\s*[{(]?\s*` + sudo + `$`)
	guard       = regexp.MustCompile(`(?s)^.*?\bthen\b`)
	anyFetch    = regexp.MustCompile(`\b` + fetch)
	closed      = regexp.MustCompile(`\b(?:fi|else|elif)\b`)
)

type scan struct {
	original   string
	text       string
	start, end int
	found      []Command
	partial    bool
}

func Commands(text string) (commands []Command, complete bool) {
	s := &scan{original: text, text: strings.NewReplacer("\\\n", "  ", "\\\r\n", "   ").Replace(text), end: len(text)}
	piped := pipedRun.MatchString(s.text)
	if piped {
		s.addAll(Decoded, decodedPipe)
	}
	if contains(text, "atob", "base64", "xxd") {
		s.addAll(Decoded, decodedEval)
	}
	fetches, links := contains(text, "curl", "wget"), contains(text, "githubusercontent.com/", "/raw/")
	inline := contains(text, "(curl", "(wget", "`curl", "`wget")
	for _, step := range steps(s.text) {
		s.start, s.end = step[0], step[1]
		if fetches && piped {
			s.addAll(Piped, fetchPiped)
		}
		if inline {
			s.addAll(Piped, fetchInline)
		}
		if fetches && links {
			s.addSaved()
		}
		if links {
			s.addAll(Script, scriptURL)
		}
	}
	return s.found, !s.partial
}

func (s *scan) addAll(how string, find *regexp.Regexp) {
	for _, m := range find.FindAllStringSubmatchIndex(s.text[s.start:s.end], -1) {
		refs := []string{}
		if len(m) > 2 {
			refs = append(refs, strings.Clone(s.text[s.start+m[2]:s.start+m[3]]))
		}
		s.add(how, s.start+m[0], s.start+m[1], refs)
	}
}

func (s *scan) addSaved() {
	for at := s.start; at < s.end; {
		m := fetchSaved.FindStringSubmatchIndex(s.text[at:s.end])
		if m == nil {
			return
		}
		if fetch := s.text[at+m[2] : at+m[3]]; savesFile.MatchString(fetch) {
			s.add(Saved, at+m[0], at+m[1], refsIn(fetch))
		}
		at += m[3]
	}
}

func (s *scan) add(how string, start, end int, refs []string) {
	if len(s.found) == maxCommands {
		s.partial = true
		return
	}
	from, to := max(start-maxAround, s.start), min(end+maxAround, s.end)
	command := s.text[start:min(end, start+maxCommand)]
	if !strings.Contains(command, "://") {
		command = s.text[from+strings.LastIndexByte(s.text[from:start], '\n')+1:start] + command
	}
	s.found = append(s.found, Command{
		How: how, Text: short(s.text[start:end]), Refs: refs, Line: strings.Count(s.original[:start], "\n") + 1,
		Command: cut(command, 0, len(command)), Script: s.script(start, end, to), Around: cut(s.text, from, to),
		Missing: missing(s.text[from:start]),
	})
}

func (s *scan) script(start, end, to int) string {
	pipe := strings.LastIndexByte(s.text[start:end], '|')
	if pipe < 0 {
		return ""
	}
	m := localScript.FindStringSubmatch(s.text[start+pipe : to])
	if len(m) == 0 || readsStdin.MatchString(m[1]) {
		return ""
	}
	return strings.Clone(m[2])
}

func MissingTool(text string) string {
	tool := ""
	for i, at := range anyFetch.FindAllStringIndex(text, -1) {
		found := missing(text[max(0, at[0]-maxAround):at[0]])
		if found == "" || i > 0 && found != tool {
			return ""
		}
		tool = found
	}
	return tool
}

func missing(before string) string {
	if m := onlyWithout.FindStringSubmatch(before); len(m) > 0 && !closed.MatchString(m[2]) && !strings.Contains(guard.FindString(m[2]), "||") {
		return strings.Clone(m[1])
	}
	if m := orElse.FindStringSubmatch(before); len(m) > 0 {
		return strings.Clone(m[1])
	}
	return ""
}

func contains(text string, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
}

func refsIn(text string) []string {
	refs := []string{}
	for _, m := range contentURL.FindAllStringSubmatch(text, -1) {
		refs = append(refs, strings.Clone(m[1]))
	}
	return refs
}

func steps(text string) [][2]int {
	var out [][2]int
	start := 0
	for _, m := range stepStart.FindAllStringIndex(text, -1) {
		if m[0] > start {
			out = append(out, [2]int{start, m[0]})
		}
		start = m[0]
	}
	return append(out, [2]int{start, len(text)})
}

func short(text string) string {
	text = expression.OneLine(text)
	if len(text) > maxText {
		return cut(text, 0, maxText) + "…"
	}
	return strings.Clone(text)
}

func cut(text string, start, end int) string {
	return strings.Clone(strings.ToValidUTF8(text[max(start, 0):min(end, len(text))], ""))
}
