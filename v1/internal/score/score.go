package score

import (
	"cmp"
	"slices"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

const (
	fullLoss    = 1000
	reachShare  = 500
	waysShare   = 300
	othersShare = 200

	fullReach      = 5
	weaknessWeight = 5
	halfWeight     = 10 * weaknessWeight
	maxConventions = 10
)

func Of(findings []finding.Finding, paths []finding.Path) report.Score {
	weight := weigh(findings)
	worst := worstGrade(paths)
	if worst == "" {
		return withoutPath(findings, weight)
	}
	ways, reach := 0, 1
	for _, p := range paths {
		if p.Grade == worst {
			ways++
			reach = max(reach, reachOf(p))
		}
	}
	lost := reachShare*(reach-1)/(fullReach-1) + waysShare*(ways-1)/ways + lossFromFindings(othersShare, weight)
	return pointsAfterLoss(worst, lost)
}

func withoutPath(findings []finding.Finding, weight int) report.Score {
	if !slices.ContainsFunc(findings, isWeakness) {
		return report.Score{Grade: config.GradeA, Points: highest(config.GradeA) - min(len(findings), maxConventions)}
	}
	return pointsAfterLoss(config.GradeB, lossFromFindings(fullLoss, weight-weaknessWeight))
}

func isWeakness(f finding.Finding) bool { return !f.Convention }

func weigh(findings []finding.Finding) int {
	weaknesses, conventions := 0, 0
	for _, f := range findings {
		if f.Convention {
			conventions++
			continue
		}
		weaknesses++
	}
	if weaknesses == 0 {
		return 0
	}
	return weaknesses*weaknessWeight + conventions
}

func lossFromFindings(share, weight int) int {
	return share * weight / (weight + halfWeight)
}

func reachOf(p finding.Path) int {
	if p.Whole {
		return fullReach
	}
	return min(p.Goals(), fullReach)
}

func pointsAfterLoss(grade config.Grade, lost int) report.Score {
	lowest, top, _ := grade.Range()
	return report.Score{Grade: grade, Points: top - lost*(top-lowest)/fullLoss}
}

func highest(grade config.Grade) int {
	_, top, _ := grade.Range()
	return top
}

func worstGrade(paths []finding.Path) config.Grade {
	var worst config.Grade
	for _, p := range paths {
		worst = max(worst, p.Grade)
	}
	return worst
}

type place struct {
	code, file string
	line       int
	ref        string
}

func SetSeverities(findings []finding.Finding, paths []finding.Path) {
	grades := gradesOf(paths)
	for i := range findings {
		f := &findings[i]
		grade := grades[place{code: f.Code, file: f.File, line: f.Line}]
		for _, ref := range f.Refs {
			grade = max(grade, grades[place{code: f.Code, file: f.File, line: f.Line, ref: ref}])
		}
		f.Severity = severity(grade, f.Convention)
	}
}

func gradesOf(paths []finding.Path) map[place]config.Grade {
	grades := map[place]config.Grade{}
	add := func(at place, grade config.Grade) { grades[at] = max(grades[at], grade) }
	for _, p := range paths {
		for _, s := range p.Steps {
			if s.Code != "" && s.File != "" {
				add(place{code: s.Code, file: s.File, line: s.Line}, p.Grade)
			}
		}
		for _, s := range p.Also {
			if len(s.Refs) == 0 {
				add(place{code: s.Code, file: s.File, line: s.Line}, p.Grade)
			}
			for _, ref := range s.Refs {
				add(place{code: s.Code, file: s.File, line: s.Line, ref: ref}, p.Grade)
			}
		}
	}
	return grades
}

func severity(grade config.Grade, convention bool) string {
	switch {
	case grade == config.GradeE:
		return control.SeverityCritical
	case grade == config.GradeD:
		return control.SeverityHigh
	case grade == config.GradeC:
		return control.SeverityMedium
	case convention:
		return control.SeverityInfo
	}
	return control.SeverityLow
}

func Meaning(grade config.Grade) string {
	return cmp.Or(map[config.Grade]string{
		config.GradeE: "anyone can reach your secrets or releases today",
		config.GradeD: "a path to your secrets or releases exists, but something may block it",
		config.GradeC: "one compromised third party is enough to reach your secrets or releases",
		config.GradeB: "no way in from outside, but protections are missing",
	}[grade], "nothing significant")
}
