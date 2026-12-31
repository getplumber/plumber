package document

import (
	"slices"
)

func (d *Document) Events() map[string][]string {
	d.eventsOnce.Do(func() { d.events = d.findEvents() })
	return d.events
}

func (d *Document) findEvents() map[string][]string {
	out := map[string][]string{}
	for file, starts := range d.StartedBy() {
		for _, w := range starts {
			out[file] = append(out[file], w.On.Events()...)
		}
	}
	for _, w := range d.Workflows {
		out[w.Plumber.Path] = append(out[w.Plumber.Path], w.On.Events()...)
	}
	for file, events := range out {
		slices.Sort(events)
		out[file] = append([]string{}, slices.Compact(events)...)
	}
	return out
}
