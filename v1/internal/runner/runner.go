package runner

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/glob"
)

const (
	Unauthorized = "unauthorized"
	Unknowable   = "unknowable"

	DefaultScope = "secrets_access"
)

type Dialect struct {
	Span           *regexp.Regexp
	Fold           bool
	Hosted         []string
	HostedBy       string
	UntaggedHosted bool
}

type Settings struct {
	Scope        []string
	Authorized   [][]string
	Forbidden    []string
	ForbidHosted bool
}

type Job struct {
	Name         string
	Capabilities []capability.Capability
	Asks         []Ask
}

type Ask struct {
	Labels []string
	Matrix map[string]string
	File   string
	Line   int
}

type Verdict struct {
	Status  string `json:"status"`
	Job     string `json:"job"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Runner  string `json:"runner"`
	Message string `json:"message"`
}

type Rule struct {
	dialect   Dialect
	scope     []string
	authorize bool
	entries   [][]pattern
	forbidden []pattern
	hosted    []pattern
}

type pattern struct {
	source string
	glob   *glob.Glob
}

func Scope(capabilities []string, allJobs bool) []string {
	switch {
	case allJobs:
		return nil
	case len(capabilities) > 0:
		return capabilities
	}
	return []string{DefaultScope}
}

func NewRule(s Settings, d Dialect) Rule {
	r := Rule{dialect: d, scope: s.Scope, authorize: len(s.Authorized) > 0, forbidden: d.patterns(s.Forbidden)}
	if s.ForbidHosted {
		r.hosted = d.patterns(d.Hosted)
	}
	for _, labels := range s.Authorized {
		entry := d.patterns(labels)
		if len(entry) > 0 && len(entry) == len(labels) {
			r.entries = append(r.entries, entry)
		}
	}
	return r
}

func (d Dialect) patterns(sources []string) []pattern {
	var out []pattern
	for _, s := range sources {
		if d.Fold {
			s = strings.ToLower(s)
		}
		if g, err := glob.Compile(s); err == nil {
			out = append(out, pattern{source: s, glob: g})
		}
	}
	return out
}

func (r Rule) InScope(caps []capability.Capability) (capability.Capability, bool) {
	if r.scope == nil {
		return capability.Capability{}, true
	}
	for _, c := range caps {
		if slices.Contains(r.scope, c.Name) {
			return c, true
		}
	}
	return capability.Capability{}, false
}

func (r Rule) Verdicts(jobs []Job) []Verdict {
	out := []Verdict{}
	for _, job := range jobs {
		c, ok := r.InScope(job.Capabilities)
		if !ok {
			continue
		}
		for _, a := range job.Asks {
			labels := make([]label, len(a.Labels))
			for i, l := range a.Labels {
				labels[i] = r.dialect.label(l)
			}
			status, reason := r.verdict(labels)
			if status == "" {
				continue
			}
			out = append(out, Verdict{
				Status:  status,
				Job:     job.Name,
				File:    a.File,
				Line:    a.Line,
				Runner:  strings.Join(a.Labels, ","),
				Message: message(job.Name, c, a, reason),
			})
		}
	}
	slices.SortStableFunc(out, func(a, b Verdict) int {
		return cmp.Or(cmp.Compare(a.Job, b.Job), cmp.Compare(a.Runner, b.Runner))
	})
	return out
}

func (r Rule) verdict(labels []label) (status, reason string) {
	var unknown string
	for _, f := range r.forbidden {
		for _, l := range labels {
			if l.matches(f) {
				return Unauthorized, fmt.Sprintf("and %#q is a forbidden label", l.text)
			}
			if unknown == "" && l.couldMatch(f) {
				unknown = fmt.Sprintf("and %#q could hold a forbidden label", l.text)
			}
		}
	}
	if r.hosted != nil {
		switch s, why := r.onHosted(labels); s {
		case Unauthorized:
			return s, why
		case Unknowable:
			unknown = cmp.Or(unknown, why)
		}
	}
	if r.authorize {
		possible := false
		for _, e := range r.entries {
			switch satisfies(e, labels) {
			case satisfied:
				return orUnknown(unknown)
			case maybe:
				possible = true
			}
		}
		if !possible {
			return Unauthorized, "which satisfies no authorized runner"
		}
		unknown = cmp.Or(unknown, "whose expressions decide whether it is an authorized runner")
	}
	return orUnknown(unknown)
}

func orUnknown(reason string) (status, why string) {
	if reason == "" {
		return "", ""
	}
	return Unknowable, reason
}

func (r Rule) onHosted(labels []label) (status, reason string) {
	if len(labels) == 0 {
		if r.dialect.UntaggedHosted {
			return Unauthorized, "which " + r.dialect.HostedBy + " can pick up"
		}
		return "", ""
	}
	maybeHosted := false
	for _, l := range labels {
		if slices.ContainsFunc(r.hosted, l.matches) {
			continue
		}
		if !slices.ContainsFunc(r.hosted, l.couldMatch) {
			return "", ""
		}
		maybeHosted = true
	}
	if maybeHosted {
		return Unknowable, "which " + r.dialect.HostedBy + " could pick up depending on its expressions"
	}
	return Unauthorized, "which " + r.dialect.HostedBy + " can pick up"
}

const (
	unsatisfied = iota
	maybe
	satisfied
)

func satisfies(entry []pattern, labels []label) int {
	answer := satisfied
	for _, p := range entry {
		best := unsatisfied
		for _, l := range labels {
			if l.matches(p) {
				best = satisfied
				break
			}
			if l.couldMatch(p) {
				best = maybe
			}
		}
		if best == unsatisfied {
			return unsatisfied
		}
		answer = min(answer, best)
	}
	return answer
}

func message(job string, c capability.Capability, a Ask, reason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Job %#q", job)
	if c.Name != "" {
		fmt.Fprintf(&b, " has the capability %#q (%#q) and", c.Name, c.Tool)
	}
	if len(a.Matrix) > 0 {
		pairs := make([]string, 0, len(a.Matrix))
		for _, k := range slices.Sorted(maps.Keys(a.Matrix)) {
			pairs = append(pairs, "`"+k+"="+a.Matrix[k]+"`")
		}
		fmt.Fprintf(&b, " in the matrix combination %s", strings.Join(pairs, ", "))
	}
	fmt.Fprintf(&b, " asks for %s %s.", phrase(a.Labels), reason)
	return b.String()
}

func phrase(labels []string) string {
	quoted := make([]string, len(labels))
	for i, l := range labels {
		quoted[i] = "`" + l + "`"
	}
	switch len(quoted) {
	case 0:
		return "no runner tag,"
	case 1:
		return "the runner label " + quoted[0] + ","
	}
	return "the runner labels " + strings.Join(quoted, ", ") + ","
}
