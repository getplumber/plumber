package plan

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
)

func warnOffline(in analyzer.Input, name string, controls []check.Control) {
	said := map[string]bool{}
	for _, c := range controls {
		for _, ck := range c.Checks {
			for _, notice := range ck.OfflineNotices {
				unset := func(variable string) bool { return in.Environment[variable] == "" }
				if said[notice.Text] || len(notice.Unless) > 0 && !slices.ContainsFunc(notice.Unless, unset) {
					continue
				}
				said[notice.Text] = true
				in.Log.Warn().Msgf("%s: offline, %s", name, notice.Text)
			}
		}
	}
}
