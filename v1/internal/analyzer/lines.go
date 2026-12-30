package analyzer

import (
	"io/fs"
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/finding"
)

func linesOf(files fs.FS, findings []finding.Finding, paths []finding.Path) map[finding.Place]string {
	wanted := map[string]map[int]bool{}
	add := func(file string, line int) {
		if file == "" || line < 1 {
			return
		}
		if wanted[file] == nil {
			wanted[file] = map[int]bool{}
		}
		wanted[file][line] = true
	}
	for _, f := range findings {
		add(f.File, f.Line)
	}
	for _, p := range paths {
		for _, s := range p.Steps {
			add(s.File, s.Line)
		}
	}
	out := map[finding.Place]string{}
	for file, numbers := range wanted {
		data, err := fs.ReadFile(files, file)
		if err != nil {
			continue
		}
		all := splitLines(file, string(data))
		for n := range numbers {
			if n <= len(all) {
				out[finding.Place{File: file, Line: n}] = all[n-1]
			}
		}
	}
	return out
}

func splitLines(file, text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if ext := path.Ext(file); ext == ".yml" || ext == ".yaml" {
		text = strings.NewReplacer("\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n").Replace(text)
	}
	return strings.Split(text, "\n")
}
