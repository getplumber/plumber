package config

import "strings"

type Grade string

const (
	GradeA Grade = "A"
	GradeB Grade = "B"
	GradeC Grade = "C"
	GradeD Grade = "D"
	GradeE Grade = "E"

	maxPoints = 100
)

type gradeRange struct {
	grade           Grade
	lowest, highest int
}

func gradeRanges() []gradeRange {
	return []gradeRange{
		{grade: GradeA, lowest: 90, highest: maxPoints},
		{grade: GradeB, lowest: 71, highest: 89},
		{grade: GradeC, lowest: 51, highest: 70},
		{grade: GradeD, lowest: 31, highest: 50},
		{grade: GradeE, lowest: 0, highest: 30},
	}
}

func GradeOf(points int) Grade {
	for _, r := range gradeRanges() {
		if points >= r.lowest {
			return r.grade
		}
	}
	return GradeE
}

func (g Grade) Range() (lowest, highest int, ok bool) {
	for _, r := range gradeRanges() {
		if strings.EqualFold(string(r.grade), string(g)) {
			return r.lowest, r.highest, true
		}
	}
	return 0, 0, false
}
