package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/provider"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func init() {
	// Register provider stats builders here to avoid import cycles:
	// provider/ cannot import cmd/, so cmd/ pushes the builders in.
	provider.RegisterStatsBuilder("gitlab", func(controlName string, result *control.AnalysisResult, pc *configuration.PlumberConfig, findings []opaengine.Finding) []control.StatLine {
		return buildGitLabControlStats(controlName, result, pc, findings)
	})
	provider.RegisterStatsBuilder("github", func(controlName string, result *control.AnalysisResult, pc *configuration.PlumberConfig, findings []opaengine.Finding) []control.StatLine {
		return buildGitHubControlStats(controlName, result.GitHubStats, findings)
	})
}

// gitlabAnalysis is a test seam over p.Run, the collection entry point
// runWithProvider calls (in practice the GitLab path: it is runAnalyze's only
// caller). In the same spirit as githubAnalysis and githubAnalysisRemote
// (cmd/analyze_github.go), replacing it lets a test observe the
// Configuration collection is handed, which is how the "collection scope
// established BEFORE collection" ordering is asserted for GitLab too
// (platform decision row 62). Production code never reassigns it.
var gitlabAnalysis = func(p provider.Provider, conf *configuration.Configuration) (*control.AnalysisResult, error) {
	return p.Run(conf)
}

// runWithProvider executes the full analysis + output pipeline for any registered
// provider, replacing the per-provider if/switch chains in runAnalyze.
func runWithProvider(p provider.Provider, cmd *cobra.Command, conf *configuration.Configuration, controlsFilterList, skipControlsList []string) error {
	sp := installSpinner(conf)
	result, err := gitlabAnalysis(p, conf)
	sp.Stop()
	if err != nil {
		return err
	}

	summary := finalizeFindings(p, conf, result)

	return continueRun(p, cmd, conf, result, summary, controlsFilterList, skipControlsList)
}

// continueRun is the tail both entry points share after finalizeFindings: in
// platform mode the resolved policies are evaluated and drive everything
// (spec s2); otherwise today's single local evaluation does.
//
// The non-platform branch is the sequence both callers ran inline before, in
// the same order, so a standalone run is byte-for-byte what it was.
//
// --no-controls outranks the mode and takes that same branch. It is an
// INVENTORY run: it evaluates nothing under any mode, so there are no
// policies to report and nothing for the platform to gate, but there is still
// an inventory to write and a collection to vouch for. The platform branch
// would return early on a zero-policy run and skip both - a CI-less project
// would exit 0 having written no artifact and said nothing about why, exactly
// the empty-PBOM-as-a-result failure publishAndFinalize's no-controls guards
// exist to prevent. Those guards live down here and still run; the same
// branch's publish suppression already withholds the badge, the score push,
// the MR comment and the platform push, so nothing is published either way.
func continueRun(p provider.Provider, cmd *cobra.Command, conf *configuration.Configuration, result *control.AnalysisResult, summary complianceSummary, controlsFilterList, skipControlsList []string) error {
	if summary.platformMode && !summary.noControls {
		return runPlatformMode(p, cmd, conf, result, summary, controlsFilterList, skipControlsList)
	}
	// The contextual report closes on its final screen, so its artifacts
	// are written first: their notices print above the report, never
	// under the situation facts. A write error still waits for the report.
	writeFirst := printOutput && closesOnFinalScreen(summary)
	var writeErr error
	if writeFirst {
		writeErr = writeOutputsWithProvider(p, result, conf, summary, nil, nil)
	}
	if printOutput {
		if err := outputTextWithProvider(p, result, conf, summary, controlsFilterList, skipControlsList); err != nil {
			return err
		}
	}
	if !writeFirst {
		writeErr = writeOutputsWithProvider(p, result, conf, summary, nil, nil)
	}
	if writeErr != nil {
		return writeErr
	}
	return publishAndFinalize(p, cmd, result, conf, summary, nil)
}

// closesOnFinalScreen reports whether the text report ends on the
// contextual score's final screen: the run is priced under scoring-v4,
// its score shown or withheld (a degraded run closes on the withheld
// Score block), or it evaluated no control under a scoring-v4 request
// (nothing was priced, so the request decides). A scoring-v4 request that
// fell back to v3 for want of a situation keeps the previous layout, as
// do scoring-v3, --no-controls (score mode off) and platform mode.
func closesOnFinalScreen(s complianceSummary) bool {
	switch {
	case s.platformMode || !s.scoreMode:
		return false
	case s.score != nil:
		return scoreProfileV4(s.score)
	}
	return control.ScoreProfile == "v4"
}

// runPlatformMode is the platform-mode tail: evaluate the resolved policies,
// render one section per evaluated run, push, render the platform's verdict,
// write the artifacts from it, run the post actions, finalize.
//
// The push comes BEFORE the artifacts here, the reverse of a standalone run,
// and that order is the whole of spec s5: the single score an artifact may
// carry is the platform's global one, which only exists once the push has
// answered. Writing first (as this did) produced files and a badge with no
// score at all, and the only way to fill them without waiting would be to
// compute a local figure - the wrong-verdict failure the mode removes
// (QUESTIONS row 44). The standalone order is untouched: publishAndFinalize
// still runs after writeOutputsWithProvider on that path.
//
// A run that resolved no policy evaluates NOTHING (spec s4, invariant 5): it
// prints the one-line notice and writes no artifact. When the platform
// ANSWERED and assigned nothing, the run is still pushed, carrying the
// nothing-evaluated marker and no policy result (row 63); the platform
// records a not evaluable run and its gate answers evaluated:false, so the
// exit stays 0 unless the platform itself says otherwise. A platform the run
// could not reach is a different fact - it said nothing rather than assigned
// nothing - and keeps today's behaviour: the notice, no push, exit 0.
//
// There is no local fallback anywhere on this path - a report produced from
// the local configuration under a platform link is exactly the wrong-verdict
// failure the mode exists to remove (QUESTIONS row 44) - and an artifact
// stamped with a verdict nobody computed would be worse than none.
func runPlatformMode(p provider.Provider, cmd *cobra.Command, conf *configuration.Configuration, result *control.AnalysisResult, summary complianceSummary, controlsFilterList, skipControlsList []string) error {
	runs := evaluatePlatformPolicies(p, conf, result)
	if printOutput {
		renderRunHeader(p, result, conf)
		if result.DataCollectionDegraded {
			renderDegradedCaveat(result.DegradedReasons)
		}
	}
	// Zero runs covers both shapes of "no policy resolved": a context that
	// could not be fetched or assigned nothing, and a nil PlatformRun (the
	// platform URL is set but setupPlatformMode never ran, e.g. the project
	// path could not be resolved). renderNothingEvaluated states the reason
	// for either.
	if len(runs) == 0 {
		rc := platformRunOf(conf)
		if printOutput {
			renderNothingEvaluated(rc)
		}
		// The run still reaches the platform (row 63). Returning here lost
		// it entirely: the platform kept showing the PREVIOUS run as the
		// project's current one, so freshness lied about a project that had
		// just been analysed. The push carries the nothing-evaluated marker
		// and no policy result, the platform records a not evaluable run,
		// and no verdict is fabricated at either end.
		//
		// It goes through publishRun, the same leg every other push takes,
		// so the platform's own answer is printed and decides the exit code
		// exactly as it does everywhere else. The rest of that leg has
		// nothing to do here: summary.score is nil in platform mode by
		// construction, and publishRun skips the score-publishing step on
		// this branch, which publishes nothing under --platform but would
		// otherwise invite a badge for a verdict nobody computed.
		//
		// Only a run the platform ANSWERED is pushed, the same condition
		// buildPlatformPush marks on (RunContext.Engaged). A platform the
		// run could not reach assigned nothing because it said nothing: it
		// is not a nothing-evaluated run, the only verdict available for it
		// would be the local configuration's (the wrong-verdict failure the
		// mode exists to remove), and it keeps today's behaviour instead.
		//
		// No artifact is written and no post action runs on either branch:
		// there is no verdict to stamp on a badge, a comment or a report.
		//
		// --fail-warnings is still the other exit source spec s4 keeps, and
		// it is about the COLLECTION rather than the verdict, so
		// finalizeRun keeps deciding: a blocking answer from the platform
		// outranks it, a token failure does not.
		var platformErr error
		if rc.Engaged() {
			_, platformErr = publishRun(p, conf, result, summary, nil)
		}
		return finalizeRun(result, summary, platformErr)
	}
	if printOutput {
		renderPolicySections(p, conf, runs, controlsFilterList, skipControlsList)
		renderWarnings(result.Warnings)
		renderUnexpandedActions(os.Stdout, result.UnexpandedActions)
		// The collection-truth diagnostics outputTextWithProvider prints on
		// every standalone run. They are facts about what was COLLECTED, not
		// a verdict: the CI errors explain why an inventory is thin, and the
		// tier caveats explain why a control could not be checked on this
		// GitLab plan. Platform mode replaces the local verdict, not the
		// truth about the collection, so all five stay.
		if len(result.CiErrors) > 0 {
			printCIErrors(result)
		}
		renderApprovalRulesTierCaveat(result)
		renderMRApprovalSettingsTierCaveat(result)
		renderMRSettingsPremiumCaveat(result)
		renderSecurityPolicyTierCaveat(result)
	}
	verdict, platformErr := publishRun(p, conf, result, summary, runs)
	if err := writeOutputsWithProvider(p, result, conf, summary, runs, verdict); err != nil {
		return err
	}
	if err := runPostActions(p, cmd, result, conf, summary, runs, verdict); err != nil {
		return err
	}
	return finalizeRun(result, summary, platformErr)
}

// finalizeFindings turns a raw analysis result into the summary the rest of the
// pipeline reports on, and is deliberately the ONLY place that sequence lives:
// annotate source locations, stamp fingerprints, mark what the platform served
// as dismissed, then compute the summary.
//
// The order is load bearing twice over. The dismissed match hashes the fields
// fingerprinting canonicalizes, so marking before the stamp would match
// nothing; and the summary scores the run, so marking after it would push a
// score that still counts a dismissed finding. Both entry points go through
// here - runWithProvider for GitLab, presentResultWithProvider for the GitHub
// paths - rather than repeating the sequence, because a copy is a copy that can
// silently lose a step (the ONE thing #447's wiring is exposed to).
// defaultBranchOf is the analysed pipeline's default branch, which a
// finding on no path is priced against: the situation's, else the
// collected pipeline's; empty when neither is known.
func defaultBranchOf(result *control.AnalysisResult) string {
	if result.Situation != nil && result.Situation.DefaultBranch != "" {
		return result.Situation.DefaultBranch
	}
	for _, p := range []*ir.NormalizedPipeline{result.Pipeline, result.GitHubPipeline} {
		if p != nil && p.DefaultBranch != "" {
			return p.DefaultBranch
		}
	}
	return ""
}

func finalizeFindings(p provider.Provider, conf *configuration.Configuration, result *control.AnalysisResult) complianceSummary {
	newLocationLinker(conf, result, p.Name()).Annotate(result.Findings)
	opaengine.StampFingerprints(result.Findings, conf.GitRepoRoot)
	markPlatformDismissedFindings(conf, result)
	return buildComplianceSummary(p, result, conf)
}

// markPlatformDismissedFindings marks the findings the platform already
// served as dismissed (#447), right after fingerprints are stamped: the
// platform identity a dismissed entry matches against depends on the same
// canonical fields fingerprinting reads, so this must run after that stamp,
// not before it. No-op outside platform mode, or when the /context fetch
// itself never produced a context (a failed or skipped fetch leaves
// conf.PlatformRun.Context nil, and there is nothing served to mark
// against).
func markPlatformDismissedFindings(conf *configuration.Configuration, result *control.AnalysisResult) {
	if conf == nil || result == nil || conf.PlatformRun == nil || conf.PlatformRun.Context == nil {
		return
	}
	if n := control.MarkDismissed(result.Findings, conf.PlatformRun.Context.DismissedIssues); n > 0 {
		logrus.Debugf("dismissed_issues: marked %d finding(s) as platform-dismissed", n)
	}
}

// publishAndFinalize is the tail both analyze entry points share: publish the
// run (badge, score service, platform), let the provider run its post-analysis
// actions, then map the outcome onto the exit code. Keeping it in one place is
// what stops the two paths from drifting on things like the --no-controls
// guard below.
//
// runs are the evaluated platform policy runs (empty outside platform mode).
// They are what the push reports one entry per policy for, and what the
// "Platform verdict" block explains the platform's answer in - the same runs
// the sections above printed, so the log and the record cannot disagree.
func publishAndFinalize(p provider.Provider, cmd *cobra.Command, result *control.AnalysisResult, conf *configuration.Configuration, summary complianceSummary, runs []policyRun) error {
	// Everything here publishes or comments on a verdict. Under
	// --no-controls there is no verdict: a badge, a score push, a platform
	// push or an MR comment built from a run that evaluated nothing would
	// assert a clean pipeline nobody checked. Skip them and say which flags
	// were ignored, rather than erroring, because CI templates set these
	// globally and a hard failure would make --no-controls unusable in
	// exactly the templated pipeline that wants it.
	if conf.NoControls {
		warnInertFlagsUnderNoControls()
		// A CI config that was fetched but does not parse is not a
		// successful collection: the collector sets LimitedAnalysis and
		// returns early, so the inventory is empty. It is deliberately not
		// marked DataCollectionDegraded (it is a user-fixable finding), so
		// on a normal run the zero-control gate is what catches it.
		// --no-controls removes that gate, and exiting 0 here would ship an
		// empty PBOM as if it were complete and swallow the errors.
		if len(result.CiErrors) > 0 {
			return &IncompleteDataError{Reasons: result.CiErrors}
		}
		// A CI config that is absent, or unusable without producing error
		// strings (the collector's INVALID-status branch), leaves nothing to
		// inventory, so an empty PBOM is not a result.
		//
		// The condition is GitLabProvider.ComputeCompliance's own, verbatim,
		// so the two cannot drift apart about what "no usable pipeline"
		// means. It is scoped to GitLab because the providers disagree here
		// on purpose: GitLab zeroes the control count on a missing or
		// invalid CI (so a normal run fails the gate), while GitHub keeps
		// its count for a repo with no workflows, restored in 0.4.0 so
		// fleet scanners do not fail on CI-less repositories. --no-controls
		// removes the gate, so it must not quietly reverse either stance.
		//
		// Note the ordering: the publish suppression above is unconditional,
		// so an unusable collection cannot reach the score service either.
		// A --no-controls run never publishes, whether it ends in success
		// or in one of the failures below.
		if p.Name() == "gitlab" && (result.CiMissing || !result.CiValid) {
			return &IncompleteDataError{Reasons: []string{"no usable CI configuration found in the project, nothing to inventory"}}
		}
		return finalizeRun(result, summary, nil)
	}

	verdict, platformErr := publishRun(p, conf, result, summary, runs)
	if err := runPostActions(p, cmd, result, conf, summary, runs, verdict); err != nil {
		return err
	}
	return finalizeRun(result, summary, platformErr)
}

// publishRun is the publish leg: the hosted score badge, the platform push,
// and the platform-mode verdict block the push produces. It is split out of
// publishAndFinalize because platform mode has to run it BEFORE the artifacts
// (the only score they may carry is the one the push returns) while a
// standalone run keeps writing them first; both callers run the same steps in
// the same order, so the two paths cannot drift.
func publishRun(p provider.Provider, conf *configuration.Configuration, result *control.AnalysisResult, summary complianceSummary, runs []policyRun) (*platformVerdict, error) {
	// The score-publishing leg publishes nothing under --platform, but it is
	// not silent: an explicit --score-push says it was skipped. A linked run
	// that evaluated nothing has no score and no verdict, so there is
	// nothing to put on a badge and nothing to say about one. Every other
	// run keeps the leg.
	//
	// "Evaluated nothing" is keyed on runsProduceNoPolicyResult, the same
	// predicate buildPlatformPush/buildPolicyResults use to decide the
	// push's results array is empty (and so stamps the push's own
	// nothing-evaluated marker): an empty runs slice is one way to reach
	// it, and a linked run whose every resolved policy came back
	// Applied == false (all unappliable) is another.
	nothingEvaluated := summary.platformMode && runsProduceNoPolicyResult(runs)
	if !nothingEvaluated {
		jsonPayload := buildPublishPayload(p, conf, result, summary)
		handleScorePublishing(p, conf, result, jsonPayload)
	}
	verdict, platformErr := maybePushPlatform(p, conf, result, summary.score, runs)
	reportPlatformOutcome(conf.PlatformRun)
	// The verdict block closes the platform-mode report: it is the last
	// thing printed because it is what the exit code is, and printing it
	// before the push that produces it is not possible.
	if summary.platformMode && printOutput {
		renderPlatformVerdict(runs, verdict, platformErr)
	}
	return verdict, platformErr
}

// runPostActions hands the provider its post-analysis side effects (the
// GitLab badge and merge-request comment).
//
// In platform mode the summary they read is the platform's, not the run's:
// the score is nil there by construction, and Passed is the platform's gate
// answer rather than a local gate that did not run. Everything the badge and
// the comment then say comes from Platform (spec s5), so neither can publish
// a figure the platform did not produce.
func runPostActions(p provider.Provider, cmd *cobra.Command, result *control.AnalysisResult, conf *configuration.Configuration, summary complianceSummary, runs []policyRun, verdict *platformVerdict) error {
	if cmd == nil {
		return nil
	}
	pas := provider.PostActionSummary{
		Passed:     summary.passed(),
		GateLine:   summary.gateLine(),
		Score:      summary.score,
		ScoreMode:  summary.scoreMode,
		ScorePoint: summary.scorePoint,
	}
	if summary.platformMode {
		pas.Passed = platformGatePassed(verdict)
		pas.Platform = platformPostSummary(runs, verdict)
	}
	return p.PostAnalysisActions(cmd, result, conf, pas)
}

// inertFlagsUnderNoControls lists the flags that read or publish a score and
// are therefore no-ops on a --no-controls run, so the user is told once
// instead of quietly getting less than they asked for.
func inertFlagsUnderNoControls() []string {
	var ignored []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--min-points", minPointsSet},
		{"--min-score", minScore != ""},
		{"--threshold", thresholdSet},
		{"--score", showScore},
		{"--score-point", showScorePoint},
		{"--badge", badge},
		{"--score-push", pushScore},
		{"--mr-comment", mrComment},
		{"--platform", platformURL != ""},
		{"--sarif", sarifFile != ""},
		{"--glsast", glsastFile != ""},
	} {
		if f.set {
			ignored = append(ignored, f.name)
		}
	}
	return ignored
}

// warnInertFlagsUnderNoControls prints that one-time notice.
func warnInertFlagsUnderNoControls() {
	if ignored := inertFlagsUnderNoControls(); len(ignored) > 0 {
		fmt.Fprintf(os.Stderr, "Note: --no-controls evaluated nothing, so there is no score to gate or publish; ignored: %s\n", joinStrings(ignored))
	}
}

// applyControlScope copies the run's control-scope flags onto conf: which
// controls to run (--controls / --skip-controls) and whether to run any at
// all (--no-controls).
//
// The three analyze entry points all go through here rather than assigning
// the fields themselves. The whole --no-controls safety chain (score
// withholding, MarkAllSkipped, publish suppression, the gate no-op) keys off
// conf.NoControls, so one provider path quietly losing the assignment would
// evaluate everything, score it and publish it for a user who asked for no
// verdict at all.
func applyControlScope(conf *configuration.Configuration, includeOnly, skip []string) {
	conf.ControlsFilter = includeOnly
	conf.SkipControlsFilter = skip
	conf.NoControls = noControls
}

// providerControlEntries returns the provider's catalog with this run's skip
// semantics already applied: --no-controls marks every entry skipped, so no
// artifact can stamp a verdict on a control that never ran; otherwise the
// --controls / --skip-controls filter applies as usual.
//
// Every artifact writer that reports a PER-CONTROL status must go through
// here. control.StatusFor returns "passed" for an unskipped control with
// zero findings on a valid run, and under --no-controls the two filters are
// empty by construction (they are mutually exclusive with the flag), so a
// writer calling MarkSkippedByFilter directly marks nothing and reports a
// clean posture for a run that evaluated nothing.
func providerControlEntries(p provider.Provider, conf *configuration.Configuration) []control.ControlEntry {
	entries := p.Controls(conf.PlumberConfig)
	if conf.NoControls {
		control.MarkAllSkipped(entries, noControlsSkipReason)
		return entries
	}
	control.MarkSkippedByFilter(entries, conf.ControlsFilter, conf.SkipControlsFilter)
	return entries
}

// buildComplianceSummary assembles the gate inputs for a run: the Plumber
// Score (the default gate), the score-gate flags, and — only to serve the
// deprecated --threshold gate — the legacy passing-controls percentage.
func buildComplianceSummary(p provider.Provider, result *control.AnalysisResult, conf *configuration.Configuration) complianceSummary {
	compliance, controlCount := p.ComputeCompliance(result, conf)
	// The score banner is shown by default (#218); --score is a no-op.
	// Under --no-controls nothing was evaluated, so zero findings would
	// otherwise compute a perfect 100/100 and stamp it on the banner, the
	// JSON report, the PBOM and the CycloneDX output. scoreMode=false is
	// the existing withhold-the-score path (every consumer already guards
	// on a nil score), so the outputs carry no score instead of a fake one.
	scoreMode := !conf.NoControls
	// platformPolicyMode, not the bare link: --no-controls takes the
	// standalone branch in continueRun under every mode, and this flag is
	// what the writers key on. Set from the link alone, a linked inventory
	// run wrote a report claiming platformMode with an empty policies array
	// and none of the local blocks it takes the standalone branch to produce
	// (the re-review finding). One condition, stated once, for the routing
	// and for what the artifacts then say about it.
	platformMode := platformPolicyMode(conf.NoControls)
	// In platform mode there is no run-level score to compute: every verdict
	// comes from the policies the platform resolved (spec s2), each with its
	// own score over its own control set. A local figure computed here would
	// be the one that contradicted the platform's (QUESTIONS row 44), so it
	// is not computed at all rather than computed and hopefully ignored.
	//
	// scoreMode is deliberately left alone: it is the --no-controls withhold
	// switch, and flipping it would change what an artifact says about WHY
	// there is no score. Every consumer of the score already guards on nil
	// (the JSON report, the PBOM writers, the banner, the badge, the MR
	// comment, the gate), so a nil here withholds rather than crashes.
	//
	// controlCount (from ComputeCompliance) is not the right gauge for this:
	// GitLab's own compliance already excludes not_evaluable controls, but
	// GitHub's does not, so a run whose enabled controls are all
	// config_required can carry a nonzero controlCount while nothing was
	// actually checked. evaluatedCount reads each entry's real StatusFor
	// instead (platform decision row 45): pass or fail only, the same
	// definition of "evaluated" the render and push layers use.
	evaluatedCount := control.EvaluatedControlCount(providerControlEntries(p, conf), result)
	score := computeScoreResult(result, scoreMode, evaluatedCount)
	// Annotate findings with their v4 story (contextual severity, base
	// severity, role, path ids, path sentence) right after the score that
	// would carry that story is computed, and only when it actually is a
	// v4 score: scoreProfileV4 reads score.ProfileID, not the bare
	// --score-profile flag, so a v4 request that fell back to v3 for lack
	// of a situation (control.situationUnavailable) annotates nothing,
	// exactly like a plain v3 run.
	//
	// Never in platform mode: there each policy is a run of its own, and
	// control.ReEvaluateForConfig annotates that policy's findings against
	// its own paths. The run-level paths here are the local
	// configuration's, which this mode does not publish, so they are
	// dropped along with the local score.
	//
	// Never when the score itself is withheld: a degraded run can still
	// evaluate a control and price a v4 score (StatusFor fails a control on
	// its findings before it ever looks at the degraded reasons), but every
	// render path hides that score behind scoreWithheld, so the machine-
	// readable outputs (SARIF, GLSAST, CSV, OCSF, JSON) have to read the
	// same predicate or they would ship the contextual story the human-
	// facing report withholds.
	if scoreProfileV4(score) && !platformMode && !scoreWithheld(score, scoreMode, result.DataCollectionDegraded) {
		control.AnnotateFindingsV4(result)
	}
	if platformMode {
		score = nil
		result.Paths = nil
	}
	return complianceSummary{
		compliance:   compliance,
		controlCount: controlCount,
		threshold:    threshold,
		thresholdSet: thresholdSet,
		minPoints:    minPoints,
		minPointsSet: minPointsSet,
		minScore:     minScore,
		score:        score,
		scoreMode:    scoreMode,
		scorePoint:   showScorePoint,
		noControls:   conf.NoControls,
		platformMode: platformMode,
	}
}

// outputTextWithProvider renders terminal output using the provider's catalog
// and stats builder — the shared path for both GitLab and GitHub.
func outputTextWithProvider(p provider.Provider, result *control.AnalysisResult, conf *configuration.Configuration, s complianceSummary, controlsFilterList, skipControlsList []string) error {
	renderRunHeader(p, result, conf)

	// The zero-control warning describes a run that meant to check something
	// and could not. Under --no-controls that is the request, not a failure;
	// the header already says so. CI errors are the exception: they are why
	// the artifacts are empty, so they stay visible.
	switch {
	case s.controlCount == 0 && !s.noControls:
		printNoControlsWarning(result)
	case s.noControls && len(result.CiErrors) > 0:
		printCIErrors(result)
	}
	if result.DataCollectionDegraded {
		renderDegradedCaveat(result.DegradedReasons)
	}

	// The contextual layout (the individual findings blocks, the attack
	// paths, the Score block as the last lines) is the report of every
	// scoring-v4 run, its score shown or withheld. The contextual
	// severities, roles and path ids are shown only when the score is: a
	// withheld score (a degraded run, or nothing evaluated) states no tier
	// and no best fix, so its findings carry their registry severity and
	// no path prints. scoreWithheld is the one condition every output
	// reads.
	v4 := closesOnFinalScreen(s)
	withheld := scoreWithheld(s.score, s.scoreMode, result.DataCollectionDegraded)
	controls, groups := buildProviderControlSummariesAndGroups(p, result, conf.PlumberConfig, conf.PlatformRun.Active(), controlsFilterList, skipControlsList, v4 && !withheld)
	// Nothing was selected, so listing every control as "skipped" is noise
	// that reads like a misconfiguration.
	if s.noControls {
		controls, groups = nil, nil
	}
	// On a degraded run the per-control verdict is untrustworthy; render only
	// the findings we DID surface (a real violation on partial data is still
	// real) and drop the green stat blocks (#220).
	filteredGroups := filterGroupsForDegraded(groups, result.DataCollectionDegraded)
	if v4 {
		opts := reportBlock
		opts.ScorePoint = s.scorePoint
		shown := s.score
		if withheld {
			shown = nil
		}
		renderFindingGroupsV4(filteredGroups, shown, result.Findings, opts)
	} else {
		renderFindingGroups(filteredGroups)
	}
	renderWarnings(result.Warnings)
	renderUnexpandedActions(os.Stdout, result.UnexpandedActions)
	renderApprovalRulesTierCaveat(result)
	renderMRApprovalSettingsTierCaveat(result)
	renderMRSettingsPremiumCaveat(result)
	renderSecurityPolicyTierCaveat(result)

	// Under the contextual score the report closes on the final screen
	// and has no Summary section: the path blocks and the other findings
	// already say each control's findings at their contextual severity,
	// and the verdict against the gate is a line of the score block. A
	// withheld score closes on the same block, saying why there is none.
	if v4 {
		if withheld {
			renderWithheldScreen(os.Stdout, detectTermCaps(), withheldScoreOf(result))
			return nil
		}
		st := s.gateStatus()
		renderFinalScreen(os.Stdout, s.score, detectTermCaps(), s.scorePoint,
			finalNotes{Status: &st, NotEvaluated: countNotEvaluated(groups)})
		return nil
	}

	printSectionHeader("Summary")
	fmt.Println()

	if crit := control.CriticalIssueCodesSorted(result); len(crit) > 0 {
		fmt.Printf("  %s▶ Critical findings:%s %s\n", colorRed, colorReset, joinStrings(crit))
		fmt.Println()
	}

	// A run that could not evaluate part of its controls must say so beside
	// the verdict. The Plumber Score is deduction-based, so dropping the
	// findings of an unevaluated control makes the score go UP: a run that
	// checked nothing scores 100/A. The bucket above lists which controls,
	// but a reader who skims to the Status line has to see the caveat too.
	if n := countNotEvaluated(groups); n > 0 {
		fmt.Printf("  %s⚠️  %d control(s) could not be evaluated — the score below is computed over the rest%s\n\n",
			colorYellow, n, colorReset)
	}

	switch {
	case result.DataCollectionDegraded:
		fmt.Printf("  Status: %s%sINCOMPLETE (data collection failed)%s\n\n", colorBold, colorYellow, colorReset)
	case s.passed():
		fmt.Printf("  Status: %s%sPASSED ✓%s %s(%s)%s\n\n", colorBold, colorGreen, colorReset, colorDim, s.gateLine(), colorReset)
	default:
		fmt.Printf("  Status: %s%sFAILED ✗%s %s(%s)%s\n\n", colorBold, colorRed, colorReset, colorDim, s.gateLine(), colorReset)
	}

	// On a degraded run suppress the issues table when empty (it would imply a
	// clean pipeline we never evaluated) and the score, which would present
	// partial data as a verdict (#220).
	// Under --no-controls there are no controls to tabulate, and an empty
	// "(none with findings)" table reads like a clean scan.
	if (!result.DataCollectionDegraded || len(result.Findings) > 0) && !s.noControls {
		printIssuesTable(controls)
		fmt.Println()
	}

	if s.noControls {
		printNoControlsSummary()
	}
	printSummaryScoreBanner(s.score, s.scoreMode, result.DataCollectionDegraded)
	if s.scorePoint && s.score != nil && !result.DataCollectionDegraded {
		printScoreBreakdown(s.score)
	}
	return nil
}

// countNotEvaluated counts the controls actually rendered in the Not
// Evaluated bucket, rather than the entries in result.NotEvaluable. The two
// can differ — a control the operator disabled is skipped before it is ever
// bucketed — and a summary line that disagrees with the section above it is
// worse than no summary line.
func countNotEvaluated(groups []findingGroup) int {
	n := 0
	for _, g := range groups {
		if !g.Skipped && g.NotEvaluable {
			n++
		}
	}
	return n
}

// buildProviderControlSummariesAndGroups builds the control summary and finding
// group slices for any provider using the provider's catalog and registered
// stats builder.
//
// pc is the configuration the result was evaluated under, and it is a
// parameter rather than conf.PlumberConfig because in platform mode that is
// the POLICY's configuration, not the run's: a section rendered from the
// local config would enumerate controls the policy never declared.
//
// linked is conf.PlatformRun.Active(): whether this run is linked to the
// platform at all. It decides which not-evaluated bucket below applies (row
// 62) - the caller supplies it rather than this function inspecting a
// *configuration.Configuration itself, because the platform-render caller
// passes r.Config (the POLICY's configuration), never the run's conf.
//
// v4 is whether the caller renders the scoring-v4 view of this result: every
// item then carries its contextual severity, role and path ids (read
// against result.Paths), and a control's Summary severity is the strongest
// contextual severity among its findings. False renders exactly what v3
// always has.
func buildProviderControlSummariesAndGroups(p provider.Provider, result *control.AnalysisResult, pc *configuration.PlumberConfig, linked bool, controlsFilterList, skipControlsList []string, v4 bool) ([]controlSummary, []findingGroup) {
	findingsByControl := control.FindingsByControl(result.Findings)
	entries := p.Controls(pc)
	control.MarkSkippedByFilter(entries, controlsFilterList, skipControlsList)
	dataCollectionFailed := !result.CiValid && !result.CiMissing

	controls := make([]controlSummary, 0, len(entries))
	groups := make([]findingGroup, 0, len(entries))
	for _, e := range entries {
		findings := findingsByControl[e.ControlName]
		if e.ControlName == "branchMustBeProtected" {
			sortBranchProtectionFindingsForDisplay(findings)
		}
		codes, items := findingsToItems(findings, result.Paths, v4, defaultBranchOf(result), result.Situation)
		dismissed := 0
		for _, item := range items {
			if item.Dismissed {
				dismissed++
			}
		}
		// A control decided without the pipeline (the member quota, on an
		// invalid CI file) is not part of the blanket skip: its verdict is real.
		skipped := e.Skipped || (dataCollectionFailed && !result.DecidedOffPipeline(e.ControlName))
		stats := provider.BuildControlStats(p.Name(), e.ControlName, result, pc, findings)
		// A control whose lane supplied nothing must not render as passed.
		//
		// On a run LINKED to the platform, the bucket is
		// control.StatusFor(...) == control.StatusError: the same
		// predicate the push uses (platformFindingsFor) and the same one
		// EvaluatedControlCount already reads for row 45, so the job log
		// and the platform record can no longer disagree about what was
		// evaluated (platform decision row 62).
		//
		// A STANDALONE run keeps the older, narrower bucket, keyed on
		// result.NotEvaluable alone rather than on StatusFor: StatusFor
		// also returns StatusError for the run-wide degradation signals
		// (nil ProtectionData/VariablesData, CiMissing, ...), and
		// re-bucketing those on a run the platform never reads would
		// change what this terminal has always printed - a deliberate
		// earlier decision (nothing platform-side depends on it), kept
		// unchanged rather than widened along with the linked case.
		//
		// The REASON is still only the machine-readable one this run
		// recorded: the older run-wide signals name no single control, and
		// inventing a reason for them here would be worse than printing
		// none - the same rule notEvaluableReasonData applies on the push.
		reason := ""
		notEvaluable := false
		if !skipped && result != nil {
			if linked {
				notEvaluable = control.StatusFor(e, result, len(findings)) == control.StatusError
				reason = result.NotEvaluable[e.ControlName]
			} else {
				reason, notEvaluable = result.NotEvaluable[e.ControlName]
			}
		}
		// #447: the Controls table's issue count and per-severity tally
		// deliberately count EVERY finding, dismissed ones included. This is
		// not an oversight next to renderFailedControl's "N issues, M
		// dismissed" header: a dismissed finding still exists in this run's
		// output (it is never dropped, only excluded from the score, per
		// forEachIssueCode in control/scoring.go), and this table is a
		// per-control inventory, not the live verdict. Collapsing the row
		// count when every finding of a control happens to be dismissed
		// would make the control's row look emptier than what actually ran.
		controls = append(controls, controlSummary{
			name:       e.DisplayName,
			issues:     len(items),
			skipped:    skipped,
			codes:      uniqueSortedIssueCodeStrings(codes),
			bySeverity: control.SeverityCountsFromIssueCodes(codes),
		})
		groups = append(groups, findingGroup{
			Title:              e.DisplayName,
			Skipped:            skipped,
			SkipReason:         e.SkipReason,
			NotEvaluable:       notEvaluable,
			NotEvaluableReason: reason,
			Stats:              stats,
			Findings:           items,
			Dismissed:          dismissed,
		})
	}
	return controls, groups
}

// writeOutputsWithProvider writes all requested artifact files (JSON, PBOM,
// CycloneDX, SARIF, GitLab SAST, JUnit, CSV, OCSF) using the provider's writers.
//
// runs and verdict are the platform-mode inputs (spec s5), nil on every other
// path: the evaluated policy runs are what the reports describe per policy,
// and the push response's global score is the only run-level score they may
// carry. Both nil, every writer produces exactly the bytes it always has.
//
// The finding-derived reports (SARIF, GitLab SAST, JUnit) are written from
// the UNION of the policy runs rather than from the collected result: their
// consumers key on one result per finding, and the collected result's
// findings are the LOCAL configuration's, which platform mode does not
// publish. CSV and OCSF are not exceptions: both take reportResult and runs
// too, and so describe the same policy union as every other artifact.
func writeOutputsWithProvider(p provider.Provider, result *control.AnalysisResult, conf *configuration.Configuration, s complianceSummary, runs []policyRun, verdict *platformVerdict) error {
	// Artifacts are still written on a degraded run (they are files the user
	// asked for, and the exit-3 gate, not the file's absence, protects CI).
	// Each format stamps itself degraded; warn so a partial report is not
	// mistaken for authoritative (#220).
	if result.DataCollectionDegraded && (outputFile != "" || pbomFile != "" || pbomCycloneDXFile != "" || sarifFile != "" || glsastFile != "" || junitFile != "" || csvFile != "" || ocsfFile != "") {
		fmt.Fprintf(os.Stderr, "Note: data collection was incomplete; the artifacts are written but marked degraded, treat them as partial.\n")
	}
	// Resolve the analyzed commit once and stamp it on the result, so every
	// artifact writer below reports the same commit the same way (#443).
	result.ArtifactCommitSHA, result.ArtifactRef = resolveArtifactRef(p, result, conf)
	result.ArtifactRepoURI = artifactRepoURI(conf, result, p.Name())
	// Everything platform-mode below is nil or unchanged outside it, which is
	// what makes every writer take exactly the path it always took.
	platformPBOM := platformPBOMSummary(runs, verdict)
	if platformPBOM != nil {
		platformPBOM.ForbiddenTagEvaluated, platformPBOM.AuthorizedSourceEvaluated = platformImageControlsEvaluated(p, runs)
	}
	// The run-level score the PBOM writers stamp. buildComplianceSummary
	// already leaves it nil in platform mode; nilling it again here is the
	// same belt and braces the JSON report applies, because these two are the
	// only writers that would carry a local grade if that ever changed. A
	// withheld score (a degraded run) reaches no PBOM either, as it reaches
	// no terminal.
	score := s.score
	if s.platformMode || scoreWithheld(score, s.scoreMode, result.DataCollectionDegraded) {
		score = nil
	}
	// reportResult is what every FINDING-DERIVED artifact is written from. In
	// platform mode that is the policy runs' union, never the collected run's
	// own findings, which are the local configuration's (spec s5 + the review
	// ruling: every output derives from the policies). It carries the same
	// collected inventory and run-level facts, so the PBOM's images and
	// includes are unchanged; only what a finding asserts about them moves.
	//
	// The JSON report is the exception: it reads `result` because its policy
	// entries carry each run's findings separately, which is a strictly richer
	// view than the union.
	reportResult := result
	if len(runs) > 0 {
		reportResult = platformUnionResult(result, runs)
	}
	// The JSON report goes to --output when asked, and always to the run
	// cache, where `plumber explain -a` reads it back. The cache never fails
	// the run, and keeps nothing when the report could not be built.
	//
	// capabilities is a second, pure call to the same recognizer the PBOM
	// writers call below (provider.CapabilitiesOf): cheap, and it keeps this
	// call site free of threading a PBOM-writer result through just to share
	// one slice.
	params := jsonOutputParams{
		filePath: outputFile, provider: p.Name(), includeOnly: conf.ControlsFilter, skip: conf.SkipControlsFilter,
		noControls: conf.NoControls, capabilities: provider.CapabilitiesOf(result, conf),
	}
	payload, jsonErr := buildAnalysisJSONReport(result, conf.PlumberConfig, s, params, runs, verdict)
	if jsonErr == nil {
		cacheReport(p.Name(), result.ProjectPath, payload)
	} else {
		logrus.Debugf("run cache: no report to keep: %v", jsonErr)
	}
	if outputFile != "" {
		if jsonErr != nil {
			return jsonErr
		}
		if err := os.WriteFile(outputFile, payload, 0o644); err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Results written to: %s\n", outputFile)
	}
	if pbomFile != "" {
		if err := p.WritePBOM(reportResult, conf, pbomFile, score, s.scoreMode, platformPBOM); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "PBOM written to: %s\n", pbomFile)
	}
	if pbomCycloneDXFile != "" {
		if err := p.WritePBOMCycloneDX(reportResult, conf, pbomCycloneDXFile, score, s.scoreMode, platformPBOM); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "PBOM (CycloneDX) written to: %s\n", pbomCycloneDXFile)
	}
	// SARIF and the GitLab SAST report have no honest empty form. An
	// empty SARIF is the documented signal that makes Code Scanning clear
	// previously-reported alerts, and buildGLSAST leaves Scan.Status at
	// "success", so uploading either from a run that evaluated nothing
	// dismisses real alerts and shows a clean dashboard for a pipeline
	// nobody checked. There is no field that fixes that, so they are not
	// written at all; warnInertFlagsUnderNoControls names them.
	if sarifFile != "" && !conf.NoControls {
		if err := writeSARIFToFile(reportResult, sarifFile, p.Name()); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "SARIF written to: %s\n", sarifFile)
	}
	if glsastFile != "" && !conf.NoControls {
		if err := writeGLSASTToFile(reportResult, glsastFile, p.Name()); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "GitLab SAST report written to: %s\n", glsastFile)
	}
	// JUnit is a test report, not a security report: --no-controls has an
	// honest representation for it (every control <skipped>), so unlike the
	// two formats above it is still written. An empty <testsuites> document
	// keeps a GitLab `artifacts:reports:junit` upload from failing with a
	// missing-report warning.
	if junitFile != "" {
		if err := writeJUnitToFile(p, reportResult, conf, junitFile, runs); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "JUnit report written to: %s\n", junitFile)
	}
	if csvFile != "" {
		if err := writeCSVToFile(p, reportResult, conf, csvFile, runs); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "CSV written to: %s\n", csvFile)
	}
	if ocsfFile != "" {
		if err := writeOCSFToFile(p, reportResult, conf, ocsfFile, runs); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "OCSF report written to: %s\n", ocsfFile)
	}
	return nil
}

// presentResultWithProvider runs the compliance + output pipeline for an
// already-obtained AnalysisResult. Used by GitHub paths that run their own
// analysis call (local scan, remote fetch) before handing off to the shared
// pipeline.
func presentResultWithProvider(p provider.Provider, cmd *cobra.Command, result *control.AnalysisResult, conf *configuration.Configuration) error {
	// The GitHub paths reach the shared pipeline here rather than through
	// runWithProvider, so platform mode has to be established here too.
	// Without it conf.PlatformRun stays nil, the resolved policy set is
	// never fetched, and every GitHub platform push is keyed name-only.
	//
	// Who actually reaches the guard below, plainly:
	//
	//   - a LINKED GitHub run does not. Both GitHub entry points now
	//     establish platform mode BEFORE their collection, so the resolved
	//     policy set feeds their data lanes (row 62) and conf.PlatformRun is
	//     already set by the time the run gets here.
	//   - a STANDALONE run reaches it on every single pass, because nothing
	//     ever sets PlatformRun for it, and that is harmless rather than
	//     wasteful: setupPlatformMode returns (nil, nil) as soon as it sees
	//     pushing is off, applyCollectionScope then finds no policy and
	//     leaves CollectionConfigs empty (so collection keeps reading the
	//     run's own configuration), and reportPlatformMode prints nothing.
	//   - a caller arriving with no run context while pushing IS on is what
	//     the guard is really for: that run still needs the policy set for
	//     the push and the operator-facing report.
	if conf != nil && conf.PlatformRun == nil {
		rc, err := setupPlatformMode(p, conf)
		if err != nil {
			return err
		}
		conf.PlatformRun = rc
		applyCollectionScope(p, conf)
		reportPlatformMode(conf.PlatformRun)
	}

	summary := finalizeFindings(p, conf, result)
	return continueRun(p, cmd, conf, result, summary, conf.ControlsFilter, conf.SkipControlsFilter)
}

func joinStrings(ss []string) string {
	result := ""
	for i, s := range ss {
		if i > 0 {
			result += ", "
		}
		result += s
	}
	return result
}

// installSpinner attaches a progress spinner to conf when output is enabled and
// not in verbose mode, starts it, and returns it so the caller can stop it.
// The spinner is skipped when stderr is not a terminal (CI logs, redirects):
// its \r-based redraws would land as garbled progress lines in the captured
// output.
func installSpinner(conf *configuration.Configuration) *progressSpinner {
	sp := newSpinner()
	if shouldShowProgress(printOutput, verbose, term.IsTerminal(int(os.Stderr.Fd()))) {
		conf.ProgressFunc = func(step, total int, message string) {
			sp.Update(step, total, message)
		}
		sp.InstallLogHook()
		sp.Start()
	}
	return sp
}

// shouldShowProgress decides whether the interactive progress bar is
// rendered. It requires a real terminal on stderr: the bar redraws
// in place with `\r`, and a non-TTY consumer (CI job logs, a file, a
// pipe) renders every redraw as its own line — hundreds of junk
// lines per run (#309). CI runs therefore get no progress frames at
// all; --verbose replaces the bar with debug logs; --print=false
// disables all human-oriented output.
func shouldShowProgress(printOutput, verbose, stderrIsTerminal bool) bool {
	return printOutput && !verbose && stderrIsTerminal
}

// computeScoreResult computes the Plumber score when score mode is active
// and at least one control was actually evaluated. Returns nil when
// scoreMode is false (--no-controls) or when evaluatedCount is zero: a run
// that checked nothing has no basis for a score, and zero findings over an
// empty or all-not_evaluable control set would otherwise compute a
// deduction-based 100/A that reads as a clean pass rather than as nothing
// having been checked (platform decision row 45).
func computeScoreResult(result *control.AnalysisResult, scoreMode bool, evaluatedCount int) *control.PlumberScoreResult {
	if !scoreMode || evaluatedCount == 0 {
		return nil
	}
	s := control.ComputeScoreForProfile(control.ScoreProfile, result)
	return &s
}

// buildPublishPayload builds the analysis JSON payload for the score badge
// push (handleScorePublishing): the same bytes buildAnalysisJSONReport produced
// for --output, so the badge record and the file on disk cannot diverge on the
// score or findings. The one deliberate exception is the analyzed CI config
// (#443), a local artifact for the AI pipeline that forScorePush drops so the
// merged pipeline content is not exported to the hosted service. The platform
// push does NOT consume this payload — maybePushPlatform
// builds its own structured envelope directly from result/conf/score — so the
// gate below is scorePush alone; skipped (nil) when the badge push is not
// configured, so a plain local run (or a --platform-only run) pays no
// marshal/hash cost for a payload nobody sends.
func buildPublishPayload(p provider.Provider, conf *configuration.Configuration, result *control.AnalysisResult, summary complianceSummary) []byte {
	scorePush, _ := effectiveScorePush()
	if !scorePush {
		return nil
	}
	var pc *configuration.PlumberConfig
	var includeOnly, skip []string
	if conf != nil {
		pc = conf.PlumberConfig
		includeOnly, skip = conf.ControlsFilter, conf.SkipControlsFilter
	}
	// nil runs / nil verdict: the hosted score service is never the platform
	// (effectiveScorePush turns the badge push off whenever --platform is on),
	// so this payload is always a standalone one.
	//
	// capabilities is not in the forScorePush exception list above: it is
	// collected data, not the merged CI config, so it ships to the hosted
	// service exactly as it ships to --output.
	payload, err := buildAnalysisJSONReport(result, pc, summary, jsonOutputParams{
		provider: p.Name(), includeOnly: includeOnly, skip: skip, forScorePush: true,
		capabilities: provider.CapabilitiesOf(result, conf),
	}, nil, nil)
	if err != nil {
		scoreWarn(fmt.Sprintf("could not build the publish payload: %v", err))
		return nil
	}
	return payload
}

// finalizeRun applies the exit-code gates in priority order: a degraded run
// (incomplete data) fails at exit 3 regardless of the gate (#220); then a
// blocking platform verdict (*PlatformGateError), which IS this run's
// verdict and so outranks --fail-warnings (row 62): exit 3 says "a check
// could not be verified", exit 1 says "the platform blocked this pipeline",
// and a run that is both must report the blocking one; then --fail-warnings
// fails at exit 3 when "could not verify" warnings exist; then the score
// gate (or the deprecated --threshold gate). A platform token failure is
// evaluated LAST so a broken id-token grant can never mask a security
// finding the scan just made.
//
// In platform mode (s.platformMode) the degraded exit 3 and the local score
// gate do not apply: a degraded collection is pushed and the platform's
// verdict decides (I3), and platformErr, a blocking gate or a token failure,
// is the only score-related exit.
func finalizeRun(result *control.AnalysisResult, s complianceSummary, platformErr error) error {
	if result.DataCollectionDegraded && !s.platformMode {
		return &IncompleteDataError{Reasons: result.DegradedReasons}
	}

	// A blocking platform verdict IS this run's verdict, so it outranks the
	// --fail-warnings exit (platform decision row 62): exit 3 says "a check
	// could not be verified", exit 1 says "the platform blocked this
	// pipeline", and a run that is both must report the blocking one.
	//
	// Only the gate outranks it. A *PlatformTokenError stays last, below the
	// local gates, so a broken id-token grant can still never mask a
	// security finding the scan just made.
	var gateErr *PlatformGateError
	if errors.As(platformErr, &gateErr) {
		return platformErr
	}
	if failWarnings && len(result.Warnings) > 0 {
		return &DegradedError{Count: len(result.Warnings)}
	}
	if err := s.gateErr(); err != nil {
		return err
	}
	return platformErr
}
