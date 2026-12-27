package secrets

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
)

const maxFileText = 1 << 20

type budget map[string]int

func (b budget) spend(file string, texts ...string) bool {
	for _, text := range texts {
		b[file] += len(text)
	}
	return b[file] <= maxFileText
}

func (b budget) report(doc *document.Document, what string) {
	for _, file := range slices.Sorted(maps.Keys(b)) {
		if b[file] > maxFileText {
			doc.Degraded.NotRead(what+" of "+file, "the file has too many of them")
		}
	}
}
