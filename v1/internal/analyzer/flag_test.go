package analyzer

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

type flagged struct {
	Analyzer

	flags []Flag
}

func (f flagged) Flags() []Flag { return f.flags }

func TestCheckRemoteFlags(t *testing.T) {
	t.Parallel()
	all := []Analyzer{
		flagged{flags: []Flag{{Name: "both"}}},
		flagged{flags: []Flag{{Name: "local", OfflineOnly: "a remote run reads its own"}}},
	}
	tests := []struct {
		name    string
		changed []string
		want    string
	}{
		{name: "no flag"},
		{name: "a flag that works remotely", changed: []string{"both"}},
		{name: "an offline-only flag", changed: []string{"both", "local"}, want: "--local works with --offline only: a remote run reads its own"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRemoteFlags(all, func(name string) bool { return slices.Contains(tt.changed, name) })
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.want)
		})
	}
}
