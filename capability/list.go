package capability

import (
	"github.com/sirupsen/logrus"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	"github.com/getplumber/plumber/internal/ir"
)

// ListFor returns the capability list a run compiles (spec 3 decision 10, 4.2, 4.6). In
// platform mode the served list (declaredCapabilities) is used exactly as is when it is not
// nil, including empty (the organization cleared its setting): there is no merge with the
// built-in list, since the platform's own default is the built-in list itself. A nil served
// list (no /context field, a failed fetch, or a served list that failed decoding or the
// bounds, already warned by declaredCapabilities) falls back to Builtin(). Standalone,
// Effective fills in every built-in name the file's list does not declare. A nil conf is a
// standalone run without the key: the built-in list.
func ListFor(conf *configuration.Configuration, l *logrus.Entry) []Declaration {
	declared := declaredCapabilities(conf, l)
	if conf != nil && conf.PlatformRun != nil {
		if declared == nil {
			return Builtin()
		}
		return declared
	}
	return Effective(declared)
}

// declaredCapabilities returns the user's declarations the effective list is
// built from (spec 4.6): in platform mode the list /context served, decoded
// tolerantly (an unknown key, a field of a platform newer than the CLI, is
// ignored and the known fields kept), every recognizer left without a pattern
// this CLI knows pruned (one debug line each; a capability left with none keeps
// its name, the disable gesture), then checked against the bounds of spec 4.2
// (the platform checked them at PUT); standalone, the .plumber.yaml key,
// re-encoded from the raw value the configuration load kept, decoded strictly
// (an unknown key or a wrong type is an error) and checked against the same
// bounds. A list that fails is never half used: one warning naming the error,
// the built-in list alone, and the run goes on. Nil means the built-in list
// only: a standalone run without the key, a platform that predates the field,
// a failed /context fetch.
func declaredCapabilities(conf *configuration.Configuration, l *logrus.Entry) []Declaration {
	if conf == nil {
		return nil
	}
	var file interface{}
	if conf.PlumberConfig != nil {
		file = conf.PlumberConfig.Capabilities
	}
	if conf.PlatformRun == nil {
		return FromFile(file, l)
	}
	if file != nil {
		l.Info("capabilities: the platform's declarations are in force, the .plumber.yaml key is ignored in platform mode")
	}
	if conf.PlatformRun.Context == nil || len(conf.PlatformRun.Context.Capabilities) == 0 {
		return nil
	}
	served, err := DecodeJSON(conf.PlatformRun.Context.Capabilities)
	if err == nil && served == nil {
		// A served JSON null decodes to no declarations at all, the same as an
		// absent field: nil here, not the empty-but-present list spec 3
		// decision 10 means (a served `[]`, which PruneEmptyRecognizers would
		// otherwise turn into a non-nil empty slice indistinguishable from it).
		return nil
	}
	if err == nil {
		served = PruneEmptyRecognizers(served, func(name string, index int) {
			l.WithFields(logrus.Fields{"capability": name, "recognizer": index}).
				Debug("capabilities: a served recognizer carries no pattern this CLI knows, pruned")
		})
		err = Validate(served)
	}
	if err != nil {
		l.WithError(err).Warn("capabilities: the platform's declarations are not valid, the built-in list is in force")
		return nil
	}
	return served
}

// WrapperRoot returns the checkout root wrapper scripts may be read under, or "" when the
// checkout is not the analyzed project at the analyzed ref. Wrapper scripts are the one
// rule that reads the disk, and they are read only when the checkout IS the analyzed
// project (CheckoutIsAnalyzedProject) AND holds the analyzed ref (CheckoutIsAtRef): the
// same two gates the CI-file read and the config digest apply. GitRepoRoot is whatever
// repository the CLI stands in; with --project naming another one, a script of this
// checkout would otherwise become wrapper_script evidence for a project that never runs
// it, which is false coverage. A nil conf has no checkout.
func WrapperRoot(conf *configuration.Configuration) string {
	l := logrus.WithField("context", "capability")
	switch {
	case conf == nil || conf.GitRepoRoot == "":
		l.Debug("capability: wrapper scripts off, the run is not in a git checkout")
		return ""
	case !conf.CheckoutIsAnalyzedProject:
		l.Debug("capability: wrapper scripts off, the checkout is not the analyzed project")
		return ""
	case !gitlab.CheckoutIsAtRef(conf.Branch):
		l.WithField("branch", conf.Branch).Debug("capability: wrapper scripts off, the checkout is not at the analyzed ref")
		return ""
	}
	return conf.GitRepoRoot
}

// Annotate recognizes the pipeline's capabilities once per run, with the run's list
// (ListFor), compiled once, so a warning about the list is logged once:
//
//   - each job's Capabilities, with every field, the provider fields of plumber#680
//     included: the per-job facts the controls read in their Rego input;
//   - the pipeline's BillCapabilities, with the bill's fields only (BillFields), which
//     Bill returns for the bill;
//   - the pipeline's DeclaredCapabilities, the names of the list.
//
// A job that matches none is left with none. A later call on the same pipeline (a
// per-policy evaluation, the bill) does nothing (CapabilitiesAnnotated). A nil pipeline is
// left alone.
func Annotate(pipe *ir.NormalizedPipeline, conf *configuration.Configuration) {
	if pipe == nil || pipe.CapabilitiesAnnotated {
		return
	}
	pipe.CapabilitiesAnnotated = true
	l := logrus.WithField("context", "capability")
	list := ListFor(conf, l)
	pipe.DeclaredCapabilities = nil
	for _, d := range list {
		pipe.DeclaredCapabilities = append(pipe.DeclaredCapabilities, d.Name)
	}
	decls := Compile(list, func(msg string) { l.Warn(msg) })
	root, wrappers := WrapperRoot(conf), map[string][]string{}
	byJob := map[string][]ir.Capability{}
	for _, m := range recognize(pipe, root, decls, wrappers) {
		byJob[m.Job] = append(byJob[m.Job], ir.Capability{Name: m.Kind, Tool: m.Tool, Evidence: m.Evidence})
	}
	for i := range pipe.Jobs {
		pipe.Jobs[i].Capabilities = byJob[pipe.Jobs[i].Name]
	}
	pipe.BillCapabilities = nil
	for _, m := range recognize(pipe, root, BillFields(decls), wrappers) {
		pipe.BillCapabilities = append(pipe.BillCapabilities, ir.JobCapability{Job: m.Job, Capability: ir.Capability{Name: m.Kind, Tool: m.Tool, Evidence: m.Evidence}})
	}
}

// Bill returns the bill's capability entries of pipe (spec 4.4), annotating it first when
// no evaluation did (a --no-controls run): what Annotate recognized with the bill's fields.
func Bill(pipe *ir.NormalizedPipeline, conf *configuration.Configuration) []Match {
	Annotate(pipe, conf)
	if pipe == nil {
		return nil
	}
	var out []Match
	for _, c := range pipe.BillCapabilities {
		out = append(out, Match{Kind: c.Name, Job: c.Job, Tool: c.Tool, Evidence: c.Evidence})
	}
	return out
}
