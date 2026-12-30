// Package grade defines the grades from A to E and their points.
package grade

import "strings"

type Grade string

const (
	A Grade = "A"
	B Grade = "B"
	C Grade = "C"
	D Grade = "D"
	E Grade = "E"

	MaxPoints = 100
)

type letterRange struct {
	grade           Grade
	lowest, highest int
}

func ranges() []letterRange {
	return []letterRange{
		{grade: A, lowest: 90, highest: MaxPoints},
		{grade: B, lowest: 71, highest: 89},
		{grade: C, lowest: 51, highest: 70},
		{grade: D, lowest: 31, highest: 50},
		{grade: E, lowest: 0, highest: 30},
	}
}

func (g Grade) Range() (lowest, highest int, ok bool) {
	for _, r := range ranges() {
		if strings.EqualFold(string(r.grade), string(g)) {
			return r.lowest, r.highest, true
		}
	}
	return 0, 0, false
}

func (g Grade) Meaning() string {
	return map[Grade]string{
		A: "nothing significant",
		B: "no way in from outside, but protections are missing",
		C: "one compromised third party is enough to reach your secrets or releases",
		D: "a path to your secrets or releases exists, but something may block it",
		E: "anyone can reach your secrets or releases today",
	}[g]
}
