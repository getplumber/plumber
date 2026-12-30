// Package score computes the grade, the points and the severities of a run.
package score

import (
	"cmp"
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/grade"
	"github.com/getplumber/plumber/v1/internal/report"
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
		return report.Score{Grade: grade.A, Points: highest(grade.A) - min(len(findings), maxConventions)}
	}
	return pointsAfterLoss(grade.B, lossFromFindings(fullLoss, weight-weaknessWeight))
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

func pointsAfterLoss(g grade.Grade, lost int) report.Score {
	lowest, top, _ := g.Range()
	return report.Score{Grade: g, Points: top - lost*(top-lowest)/fullLoss}
}

func highest(g grade.Grade) int {
	_, top, _ := g.Range()
	return top
}

func worstGrade(paths []finding.Path) grade.Grade {
	var worst grade.Grade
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
	worst := worstPaths(paths)
	for i := range findings {
		f := &findings[i]
		f.Path = worst[place{code: f.Code, file: f.File, line: f.Line}]
		for _, ref := range f.Refs {
			f.Path = worseOf(f.Path, worst[place{code: f.Code, file: f.File, line: f.Line, ref: ref}])
		}
		f.Severity = severity(f.Path, f.Convention)
	}
}

func worseOf(a, b *finding.Path) *finding.Path {
	if a == nil || b != nil && b.Grade > a.Grade {
		return b
	}
	return a
}

func worstPaths(paths []finding.Path) map[place]*finding.Path {
	worst := map[place]*finding.Path{}
	for _, p := range paths {
		add := func(at place) { worst[at] = worseOf(worst[at], &p) }
		for _, s := range p.Steps {
			if s.Code != "" && s.File != "" {
				add(place{code: s.Code, file: s.File, line: s.Line})
			}
		}
		for _, s := range p.Also {
			if len(s.Refs) == 0 {
				add(place{code: s.Code, file: s.File, line: s.Line})
			}
			for _, ref := range s.Refs {
				add(place{code: s.Code, file: s.File, line: s.Line, ref: ref})
			}
		}
	}
	return worst
}

func severity(path *finding.Path, convention bool) string {
	switch {
	case path != nil && path.Grade == grade.E:
		return catalog.SeverityCritical
	case path != nil && path.Grade == grade.D:
		return catalog.SeverityHigh
	case path != nil && path.Grade == grade.C:
		return catalog.SeverityMedium
	case convention:
		return catalog.SeverityInfo
	}
	return catalog.SeverityLow
}

func Meaning(g grade.Grade) string {
	return cmp.Or(map[grade.Grade]string{
		grade.E: "anyone can reach your secrets or releases today",
		grade.D: "a path to your secrets or releases exists, but something may block it",
		grade.C: "one compromised third party is enough to reach your secrets or releases",
		grade.B: "no way in from outside, but protections are missing",
	}[g], "nothing significant")
}
