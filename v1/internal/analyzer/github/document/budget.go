package document

import (
	"maps"
	"slices"
)

const (
	MaxFileText = 1 << 20
	textCost    = 32
)

type Budget map[string]int

func (b Budget) Spend(file string, texts ...string) bool {
	for _, text := range texts {
		b[file] += len(text) + textCost
	}
	return b[file] <= MaxFileText
}

func (b Budget) Report(doc *Document, what string) {
	for _, file := range slices.Sorted(maps.Keys(b)) {
		if b[file] > MaxFileText {
			doc.Degraded.NotRead(what+" of "+file, "the file has too many of them")
		}
	}
}
