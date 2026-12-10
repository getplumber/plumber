package provider

import (
	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
)

// CapabilitiesOf runs the capability recognizer over the analyzed pipeline:
// the one call both bills share (the --pbom artifact and the push's bom
// section), so the two documents never disagree about what the jobs do.
//
// The list compiled is spec 4.2 and 4.6's: in platform mode, the declarations
// served on /context, compiled exactly as served (spec 3 decision 10), with
// no built-in fill-in, because the platform's own default IS the built-in
// list; removing a capability on the platform must remove it everywhere,
// including a served empty list, which recognizes nothing at all. A context
// without the field (an older platform, a failed /context fetch), or a served
// list that fails decoding or the bounds, means the built-in list alone
// (capability.Builtin). Standalone, it is capability.Effective: the
// .plumber.yaml key's declarations first, the built-in list filling in every
// name they do not declare. In both modes the file's key is ignored in
// platform mode, with one info line when it is set. A pattern that does not
// compile is skipped with one warning (Compile). Nil when the run produced no
// normalized pipeline.
//
// Wrapper scripts are the one rule that reads the disk, and they are read only
// when the checkout IS the analyzed project (CheckoutIsAnalyzedProject) AND
// holds the analyzed ref (CheckoutIsAtRef): the same two gates the CI-file
// read and the config digest apply. GitRepoRoot is whatever repository the
// CLI stands in; with --project naming another one, a script of this checkout
// would otherwise become wrapper_script evidence for a project that never runs
// it, which is false coverage. Otherwise the root stays empty and the rule is
// off; the other subjects need no checkout (capability.WrapperRoot).
//
// The bill recognizes with the fields the platform accepts in it only
// (capability.BillFields, spec 4.4): the provider fields of plumber#680
// (gitlab_keywords, github_*) feed the controls and stay out of the bill
// until the platform learns them. Both come from one capability.Annotate
// per run, so the list is resolved, compiled and warned about once.
func CapabilitiesOf(result *control.AnalysisResult, conf *configuration.Configuration) []capability.Match {
	if result == nil || result.Pipeline == nil {
		return nil
	}
	return capability.Bill(result.Pipeline, conf)
}
