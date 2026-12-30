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

func Of(points int) Grade {
	for _, r := range ranges() {
		if points >= r.lowest {
			return r.grade
		}
	}
	return E
}

func (g Grade) Range() (lowest, highest int, ok bool) {
	for _, r := range ranges() {
		if strings.EqualFold(string(r.grade), string(g)) {
			return r.lowest, r.highest, true
		}
	}
	return 0, 0, false
}
