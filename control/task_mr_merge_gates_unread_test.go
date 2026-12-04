package control

import (
	"strings"
	"testing"

	"github.com/getplumber/plumber/configuration"
)

// A gate the snapshot did not carry is left out of the comparison, so the
// settings that were read keep their real deviations; the control is not
// evaluable only when nothing deviates and an expected gate was not read. Each
// gate is tracked on its own (I5, never a fabricated verdict, in either
// direction).
func TestReEvaluateForConfigUnreadGates(t *testing.T) {
	cases := []struct {
		name       string
		pipelines  *bool // snapshot value, nil = not carried
		threads    *bool
		cfg        configuration.MRSettingsControlConfig
		wantNA     bool
		wantN      int
		wantDev    []string
		msgMustNot string
	}{
		{
			name:  "real deviation is reported and names only what was read",
			cfg:   configuration.MRSettingsControlConfig{MergeMethod: strPtrT("ff"), PipelinesMustSucceed: boolPtrT(true)},
			wantN: 1, wantDev: []string{"mergeMethod"}, msgMustNot: "Pipelines must succeed",
		},
		{
			name:   "compliant settings plus an unread expected gate is not evaluable",
			cfg:    configuration.MRSettingsControlConfig{MergeMethod: strPtrT("merge"), PipelinesMustSucceed: boolPtrT(true)},
			wantNA: true,
		},
		{
			name:      "both gates read are compared normally",
			pipelines: boolPtrT(false), threads: boolPtrT(false),
			cfg:   configuration.MRSettingsControlConfig{PipelinesMustSucceed: boolPtrT(true), AllThreadsMustBeResolved: boolPtrT(true)},
			wantN: 1, wantDev: []string{"pipelinesMustSucceed", "allThreadsMustBeResolved"},
		},
		{
			name:      "only one gate carried: a policy expecting only that gate evaluates",
			pipelines: boolPtrT(false),
			cfg:       configuration.MRSettingsControlConfig{PipelinesMustSucceed: boolPtrT(true)},
			wantN:     1, wantDev: []string{"pipelinesMustSucceed"},
		},
		{
			name:      "only one gate carried: the other expected gate follows the unread rule",
			pipelines: boolPtrT(false),
			cfg:       configuration.MRSettingsControlConfig{MergeMethod: strPtrT("merge"), AllThreadsMustBeResolved: boolPtrT(true)},
			wantNA:    true,
		},
		{
			name:      "only one gate carried: both expected, the read one deviates and the finding names only it",
			pipelines: boolPtrT(false),
			cfg:       configuration.MRSettingsControlConfig{PipelinesMustSucceed: boolPtrT(true), AllThreadsMustBeResolved: boolPtrT(true)},
			wantN:     1, wantDev: []string{"pipelinesMustSucceed"}, msgMustNot: "All threads must be resolved",
		},
		{
			name:      "only one gate carried: both expected, the read one complies, the unread one makes it not evaluable",
			pipelines: boolPtrT(true),
			cfg:       configuration.MRSettingsControlConfig{PipelinesMustSucceed: boolPtrT(true), AllThreadsMustBeResolved: boolPtrT(true)},
			wantNA:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cfg
			pol := mrPolicy(&c)
			scoped := scopedMRResult(t, gateDetails(tc.pipelines, tc.threads), pol, pol, false)
			reason, na := scoped.NotEvaluableReason(controlMRSettings)
			if na != tc.wantNA || (na && reason != ReasonSnapshotLacksMergeGates) {
				t.Fatalf("not evaluable = %v (%q), want %v with %q", na, reason, tc.wantNA, ReasonSnapshotLacksMergeGates)
			}
			n, dev, msg := findings506(scoped)
			if n != tc.wantN {
				t.Fatalf("want %d ISSUE-506 findings, got %d", tc.wantN, n)
			}
			if n > 0 {
				if strings.Join(dev, ",") != strings.Join(tc.wantDev, ",") {
					t.Fatalf("deviatingSettings = %v, want %v", dev, tc.wantDev)
				}
				if tc.msgMustNot != "" && strings.Contains(msg, tc.msgMustNot) {
					t.Fatalf("message %q must not mention %q", msg, tc.msgMustNot)
				}
			}
		})
	}
}
