package plan

import "slices"

type status int

const (
	turnedOff status = iota
	needsProvider
	runs
)

type statuses map[string]status

func (s statuses) of(name string) []status {
	var out []status
	for full, st := range s {
		if matches(name, full) {
			out = append(out, st)
		}
	}
	return out
}

func (s statuses) filter(names []string, keep func([]status) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !keep(s.of(n)) })
}
