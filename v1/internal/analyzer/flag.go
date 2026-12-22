package analyzer

import (
	"fmt"
)

type Flag struct {
	Name        string
	Key         string
	Usage       string
	OfflineOnly string
}

func CheckRemoteFlags(all []Analyzer, changed func(name string) bool) error {
	for _, a := range all {
		for _, f := range a.Flags() {
			if f.OfflineOnly != "" && changed(f.Name) {
				return fmt.Errorf("--%s works with --offline only: %s", f.Name, f.OfflineOnly)
			}
		}
	}
	return nil
}
