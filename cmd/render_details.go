package cmd

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	githubpkg "github.com/getplumber/plumber/github"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/utils"
)

const (
	statTotalImages = "Total Images"
	// statUnresolvedImageRefs names the images the run could not render to a
	// literal reference, so a reader can tell an abstention from a clean
	// result rather than inferring it from numbers that do not add up.
	statUnresolvedImageRefs = "Unresolved References"
	statJobsChecked         = "Jobs Checked"
	statScriptLinesChecked  = "Script Lines Checked"
	statRequirementGroups   = "Requirement Groups"
	statSatisfiedGroups     = "Satisfied Groups"
	statActionRefsChecked   = "Action Refs Checked"
	statVariablesChecked    = "Variables Checked"
	// statExempted names what a control's configuration exempted from its
	// check (the images exemptImages let through the forbidden-tag check,
	// the jobs exemptWorkflows / exemptJobs accept the cache write risk
	// of), so an exemption stays visible in review instead of silently
	// hiding what it covers.
	statExempted = "Exempted By Configuration"
	// statPinnedByImmutableRelease / statImmutableReleaseRefs count and
	// name the ISSUE-701 tag refs accepted because the tag is backed by an
	// immutable GitHub release, so a ref that looks unpinned shows why it
	// passed.
	statPinnedByImmutableRelease = "Pinned By Immutable Release"
	statImmutableReleaseRefs     = "Immutable Release Refs"
	// statPinnedByWorkflowLockfile / statWorkflowLockfile count the step
	// refs the branch's workflow lockfile locks and say what it leaves out
	// (reusable workflows, #542). Both appear only when the branch has one.
	statPinnedByWorkflowLockfile = "Pinned By Workflow Lockfile"
	statWorkflowLockfile         = "Workflow Lockfile"
)

// statLine is an alias for control.StatLine used within the cmd package.
type statLine = control.StatLine

// detailedFinding is the unified shape used to render per-rule detail
// listings, independent of the original source. Message is printed
// verbatim; Location, when set, is rendered as a clickable file:line
// path right after the message so editors and terminals that detect
// source references (VS Code, IntelliJ, iTerm, ...) can jump straight
// to the offending job.
type detailedFinding struct {
	Code     control.ErrorCode
	Message  string
	DocURL   string
	Location string
	// Job and File are the finding's job and the file it is in, when it
	// names them: the Individual findings section says where it runs.
	Job  string
	File string
	// Inert is the reason Job can never run at all (control.JobSituation.Inert,
	// looked up by job name when findingsToItems is given the run's
	// situation): printed right after the location line so a reader sees
	// the finding's path is theoretical, not live. Empty for a job that
	// can run, or when no situation was available to look it up.
	Inert string
	// GateNote says why the finding anchors no path although its code is
	// an entry: no outsider can make its job run, or the download it
	// names never runs on the job's runner
	// (control.markGatedFindings, Data "gateNote"). Printed after the
	// location line, like Inert. Empty otherwise.
	GateNote string
	// EventPolicyNote says the finding keeps its severity because the
	// repository's Actions policies could not be read
	// (control.markEventPolicyNotes, Data "eventPolicyNote"). Printed
	// right after GateNote. Empty otherwise.
	EventPolicyNote string
	// DetailLines is optional (e.g. ISSUE-505: one headline, several sub-reasons).
	DetailLines []string
	// Dismissed mirrors opaengine.Finding.Dismissed (#447): the platform
	// already has this finding filed as dismissed. Still rendered, never
	// dropped (see renderFailedControl for the tag and the count it
	// changes).
	Dismissed bool
	// ContextualSeverity, Role and PathIDs are scoring-v4 only
	// (findingsToItems sets them when the run's score actually carries
	// the contextual formula's shape, control/score_profile.go's
	// scoreProfileV4): the finding's severity in the context of the
	// attack paths it anchors, gates or walks (control.ContextualSeverity),
	// the one-line role control.FindingLine reads out loud, and the path
	// ids control.PathIDsFor associates it with. Empty under v3, so every
	// existing branch that only checks Code stays byte-identical.
	ContextualSeverity string
	Role               string
	PathIDs            []string
	// RoleOnPath is the finding's role relative to each path it is listed
	// under (control.RoleOnPath), keyed by path id: the Attack paths
	// section reads it so a finding nested under a path it does not
	// anchor never says "Entry of" that path. Nil under v3.
	RoleOnPath map[string]string
}

// findingGroup collects everything needed to render one per-rule
// section: its title, optional stats block, and the list of findings.
type findingGroup struct {
	Title   string
	Skipped bool
	// SkipReason overrides the default "disabled in configuration"
	// string printed under a skipped header. Empty → renderer uses
	// the default; non-empty → the renderer prints "(<reason>)".
	SkipReason string
	// NotEvaluable marks a control whose data lane supplied nothing, so its
	// empty findings list means "could not check", not "compliant". It gets
	// its own bucket: rendering it under Passed would be the exact
	// false-green this status exists to prevent, and rendering it under
	// Skipped would claim the operator disabled it.
	NotEvaluable bool
	// NotEvaluableReason is the machine-readable cause, when the run
	// recorded one (e.g. include_attribution_unavailable).
	NotEvaluableReason string
	Stats              []statLine
	Findings           []detailedFinding
	// Dismissed is how many of Findings are platform-dismissed (#447):
	// still present in Findings (never dropped), counted here so
	// renderFailedControl can show the live count separately from the
	// dismissed one.
	Dismissed int
}

// renderWarnings prints the run's non-fatal "could not verify" messages,
// e.g. a known-CVE check skipped because an action's pinned commit could
// not be resolved to a version. Surfacing them keeps a degraded check
// visible instead of letting it pass silently (ISSUE-228). No-op when
// there are none.
func renderWarnings(warnings []string) {
	renderWarningsTo(os.Stdout, warnings)
}

// renderWarningsTo is renderWarnings on out. Under the offline switch
// (PLUMBER_DISABLE_GITHUB_API) a token cannot help, so the token hint is
// not printed (spec 2026-10-16 R6).
func renderWarningsTo(out io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "  %s\u26a0 Could not verify %d item(s):%s\n", colorYellow, len(warnings), colorReset)
	for _, w := range warnings {
		_, _ = fmt.Fprintf(out, "    %s\u2022%s %s\n", colorYellow, colorReset, styleChain(sanitizeTerminal(w)))
	}
	if githubpkg.APIDisabled() {
		return
	}
	// When a version stays unresolved (the authenticated read was blocked and
	// the anonymous fallback did not succeed), a user-supplied token resolves
	// it. Point there rather than leaving the user with a dead end (ISSUE-228).
	_, _ = fmt.Fprintf(out, "    %s\u21b3 set PLUMBER_METADATA_TOKEN (a token with public-repo read) to resolve blocked action versions \u2014 see the README.%s\n", colorYellow, colorReset)
}

// renderApprovalRulesTierCaveat prints a caveat when an MR approval-rule
// control ran against a project that returned zero approval rules: the feature
// requires GitLab Premium/Ultimate, and on Free the API returns an empty list,
// so the result may not reflect a real misconfiguration (see
// AnalysisResult.ApprovalRulesTierCaveat). No-op otherwise.
func renderApprovalRulesTierCaveat(result *control.AnalysisResult) {
	if result == nil || !result.ApprovalRulesTierCaveat {
		return
	}
	fmt.Println()
	fmt.Printf("  %s⚠ MR approval rules are a GitLab Premium/Ultimate feature.%s\n", colorYellow, colorReset)
	fmt.Printf("    %s•%s Disable these controls if you don't have GitLab Premium or Ultimate.\n", colorYellow, colorReset)
}

// renderMRApprovalSettingsTierCaveat prints a caveat when the MR
// approval-settings control ran against a project with no approval protection in
// effect: the feature requires GitLab Premium/Ultimate, and on Free the API
// 200-defaults every protection off, so the operator cannot lock any of them
// down (see AnalysisResult.MRApprovalSettingsTierCaveat). No-op otherwise.
func renderMRApprovalSettingsTierCaveat(result *control.AnalysisResult) {
	if result == nil || !result.MRApprovalSettingsTierCaveat {
		return
	}
	fmt.Println()
	fmt.Printf("  %s⚠ MR approval settings are a GitLab Premium/Ultimate feature.%s\n", colorYellow, colorReset)
	fmt.Printf("    %s•%s No approval protections are in effect — if you're not on GitLab Premium or Ultimate you can't set them, so disable this control.\n", colorYellow, colorReset)
}

// renderMRSettingsPremiumCaveat prints a caveat when ISSUE-506 requires
// Premium/Ultimate MR settings the project cannot turn on (merge trains,
// merged-results pipelines). It names the specific expectations so the operator
// can set them false or remove them instead of hitting an unfixable failure
// (see AnalysisResult.MRSettingsPremiumCaveatFields). No-op otherwise.
func renderMRSettingsPremiumCaveat(result *control.AnalysisResult) {
	if result == nil || len(result.MRSettingsPremiumCaveatFields) == 0 {
		return
	}
	fields := strings.Join(result.MRSettingsPremiumCaveatFields, ", ")
	fmt.Println()
	fmt.Printf("  %s⚠ These expected MR settings are GitLab Premium/Ultimate features and read as off: %s%s\n", colorYellow, fields, colorReset)
	fmt.Printf("    %s•%s If this project isn't on GitLab Premium/Ultimate it can't enable them, so set those expectations to false (or remove them) in mergeRequestSettingsMustBeCompliant. If it is, turn the feature on to satisfy the check.\n", colorYellow, colorReset)
}

// renderDegradedCaveat prints an up-front warning that the run scored
// against incomplete data because one or more collection/enrichment
// steps failed (#220). Without it a partial GitHub run looks identical
// to a clean one. No-op when there are no reasons.
func renderDegradedCaveat(reasons []string) {
	if len(reasons) == 0 {
		return
	}
	fmt.Printf("  %s⚠ Data collection was incomplete, results may be partial:%s\n", colorYellow, colorReset)
	for _, r := range reasons {
		fmt.Printf("    %s•%s %s\n", colorYellow, colorReset, sanitizeTerminal(r))
	}
	fmt.Printf("    %s↳ controls with un-collected data are listed as not evaluated; the score is withheld until the run completes cleanly.%s\n\n", colorDim, colorReset)
}

// filterGroupsForDegraded drops every group that has no findings when the
// run is data-collection-degraded, leaving only the real findings (#220).
// A control that showed "100% compliant" over partial data is untrustworthy
// (the un-collected inputs could hold violations), so its green stat block
// is suppressed; a control that found a violation keeps it, because a
// finding on partial data is still real. Returns the input unchanged when
// not degraded.
func filterGroupsForDegraded(groups []findingGroup, degraded bool) []findingGroup {
	if !degraded {
		return groups
	}
	kept := make([]findingGroup, 0, len(groups))
	for _, g := range groups {
		if len(g.Findings) > 0 {
			kept = append(kept, g)
		}
	}
	return kept
}

// renderFindingGroups prints the run's per-control sections, split into
// three buckets to keep the terminal focused on what needs attention
// (ISSUE: the old layout printed a full stat block per passing control,
// forcing the user to scroll past dozens of green sections to reach the
// failures):
//
//  1. Passing controls collapse into a single "N controls passed" block
//     that lists just the names — no stats, no separators per control.
//     A control that passed but carries a caveat stat line (something it
//     could not fully verify) keeps that ⚠ line beneath its name so the
//     warning is not silently dropped (see renderPassedControlsSummary).
//  2. Skipped controls collapse the same way, each with its skip reason.
//  3. Failing controls keep the full detail (stats + "Findings"),
//     rendered least-critical first so the control with the most
//     critical issues prints LAST — i.e. closest to the terminal prompt,
//     the first thing the user sees without scrolling up.
//
// Groups with no findings, no stats and not marked skipped are dropped
// (they would just be empty noise).
func renderFindingGroups(groups []findingGroup) {
	passed, skipped, notEvaluated, failed := bucketFindingGroups(groups)
	sortFindingGroupsWorstLast(failed)

	renderPassedControlsSummary(passed)
	renderSkippedControlsSummary(skipped)
	renderNotEvaluatedControlsSummary(notEvaluated)
	renderFailedControlsSection(failed)
}

// bucketFindingGroups is renderFindingGroups' own classification switch,
// pulled out so the scoring-v4 report flow (renderFindingGroupsV4) can
// reuse the exact same bucketing for Passed/Skipped/Not Evaluated and only
// diverge on how the Failed bucket renders.
func bucketFindingGroups(groups []findingGroup) (passed, skipped, notEvaluated, failed []findingGroup) {
	for _, g := range groups {
		switch {
		case g.Skipped:
			skipped = append(skipped, g)
		// Checked before the findings count: a control whose lane could not
		// feed it has no trustworthy verdict in either direction, and its
		// findings are dropped upstream (control.DropNotEvaluableFindings).
		case g.NotEvaluable:
			notEvaluated = append(notEvaluated, g)
		case len(g.Findings) > 0:
			failed = append(failed, g)
		case len(g.Stats) > 0:
			passed = append(passed, g)
			// else: no findings, no stats, not skipped — nothing to show.
		}
	}
	return passed, skipped, notEvaluated, failed
}

// renderFindingGroupsV4 is the contextual score's report body: the
// passed, skipped and not-evaluated summaries render exactly as under v3,
// then the other findings, then the attack path blocks, right above the
// final screen that follows them. With no score (withheld) every failing
// control's findings are individual findings, counted live, and no path
// prints.
func renderFindingGroupsV4(groups []findingGroup, score *control.PlumberScoreResult, findings []opaengine.Finding, opts pathBlockOptions) {
	passed, skipped, notEvaluated, failed := bucketFindingGroups(groups)

	renderPassedControlsSummary(passed)
	renderSkippedControlsSummary(skipped)
	renderNotEvaluatedControlsSummary(notEvaluated)

	distinct := -1
	var paths []control.AttackPath
	if score != nil {
		paths = score.Paths
		if score.OtherFindings != nil {
			distinct = score.OtherFindings.Count
		}
	}
	caps := detectTermCaps()
	renderIndividualFindings(os.Stdout, removeFindingsShownUnderAPath(failed), distinct, caps)
	renderPathBlocks(os.Stdout, paths, findings, caps, opts)
	renderExemptedNote(failed)
}

// renderExemptedNote names, for each failing control, what its
// configuration exempted (images, accepted-risk jobs). The contextual report
// prints no stat block, and an exemption raises no finding, so without this
// note it would leave no trace in the default report. A passing control carries the same
// line under its ✓ (renderPassedControlsSummary).
func renderExemptedNote(groups []findingGroup) {
	renderStatNote(groups, statExempted, "Exempted by configuration (not checked)")
	// The ISSUE-701 tag refs an immutable release lets through raise no
	// finding either; they are judged, not exempted, so they get a heading
	// of their own.
	renderStatNote(groups, statImmutableReleaseRefs, "Accepted as pinned by an immutable release")
	renderStatNote(groups, statWorkflowLockfile, "Accepted as pinned by a workflow lockfile")
}

// renderStatNote prints, under heading, the label stat line of every group
// that carries one, prefixed by the group's title.
func renderStatNote(groups []findingGroup, label, heading string) {
	var lines []string
	for _, g := range groups {
		for _, s := range g.Stats {
			if s.Label == label {
				lines = append(lines, fmt.Sprintf("    %s•%s %s: %s", colorDim, colorReset, g.Title, s.Value))
			}
		}
	}
	if len(lines) == 0 {
		return
	}
	fmt.Println()
	fmt.Printf("  %sℹ %s:%s\n", colorDim, heading, colorReset)
	for _, l := range lines {
		fmt.Println(l)
	}
}

// removeFindingsShownUnderAPath drops, from every group's Findings, any
// finding on a path (PathIDs set by findingsToItems from
// control.PathIDsFor): anchored, gated or walked, the path's block already
// tells its story. A group left with no findings is dropped entirely:
// there is nothing left for it to report under the other findings.
func removeFindingsShownUnderAPath(groups []findingGroup) []findingGroup {
	out := make([]findingGroup, 0, len(groups))
	for _, g := range groups {
		var kept []detailedFinding
		dismissed := 0
		for _, f := range g.Findings {
			if len(f.PathIDs) > 0 {
				continue
			}
			kept = append(kept, f)
			if f.Dismissed {
				dismissed++
			}
		}
		if len(kept) == 0 {
			continue
		}
		g.Findings = kept
		g.Dismissed = dismissed
		out = append(out, g)
	}
	return out
}

// renderNotEvaluatedControlsSummary prints the "Not Evaluated" section: the
// controls whose data lane supplied nothing this run.
//
// It exists because the alternative is a lie. These controls have no
// findings, so before this bucket they fell through to "✓ Passed" and the
// terminal claimed the run had verified something it never looked at. A
// platform-mode run without include attribution puts seven controls in that
// state at once.
//
// Rendered in yellow rather than green or dim: this is neither a pass nor a
// deliberate skip, it is missing information the reader has to weigh.
func renderNotEvaluatedControlsSummary(groups []findingGroup) {
	if len(groups) == 0 {
		return
	}
	printStatusSectionHeader(fmt.Sprintf("Not Evaluated (%d)", len(groups)), "?", colorYellow)
	fmt.Println()
	for _, g := range groups {
		reason := g.NotEvaluableReason
		if reason == "" {
			reason = "required data was not available"
		}
		fmt.Printf("  %s?%s %s %s(%s)%s\n", colorYellow, colorReset, g.Title, colorDim, reason, colorReset)
	}
	fmt.Println()
}

// renderPassedControlsSummary prints the "Passed Controls" section: a
// top-level section header (same visual level as Skipped / Failed /
// Summary) followed by the passing controls by name only.
//
// A control that passed only because part of its data could not be read
// carries a caveat stat line (⚠-prefixed, e.g. branchMustBeProtected when
// the token lacks Administration:Read so ISSUE-505 abstained). Collapsing
// that to a bare ✓ would silently hide "we never actually verified this" —
// the success-on-incomplete-data footgun the stats builders guard against
// — so those ⚠ lines are printed beneath the control name.
func renderPassedControlsSummary(groups []findingGroup) {
	if len(groups) == 0 {
		return
	}
	printStatusSectionHeader(fmt.Sprintf("Passed Controls (%d)", len(groups)), "✓", colorGreen)
	fmt.Println()
	for _, g := range groups {
		fmt.Printf("  %s✓%s %s\n", colorGreen, colorReset, g.Title)
		for _, s := range caveatStatLines(g) {
			fmt.Printf("      %s%s: %s%s\n", colorYellow, s.Label, s.Value, colorReset)
		}
		// An exemption is a deliberate decision rather than a caveat, but
		// it hides what it covers from the check all the same, so it stays
		// visible; so do the tags an immutable release let through and the
		// steps a workflow lockfile locks.
		for _, s := range g.Stats {
			if s.Label == statExempted || s.Label == statImmutableReleaseRefs || s.Label == statWorkflowLockfile {
				fmt.Printf("      %s%s: %s%s\n", colorDim, s.Label, s.Value, colorReset)
			}
		}
	}
	fmt.Println()
}

// statCaveatPrefix marks a stat line reporting a partial / could-not-verify
// condition. It is the same ⚠ convention used by the caveat banners above
// (renderWarnings / renderDegradedCaveat).
const statCaveatPrefix = "⚠"

// caveatStatLines returns the group's stat lines flagged as caveats.
func caveatStatLines(g findingGroup) []statLine {
	var out []statLine
	for _, s := range g.Stats {
		if strings.HasPrefix(s.Label, statCaveatPrefix) {
			out = append(out, s)
		}
	}
	return out
}

// approvalRulesUnreadableCaveat returns a single ⚠ caveat stat line when the
// approval-rules listing could not be read authoritatively (nil ProtectionData,
// or MRApprovalRulesKnown false from a 401/403). Both approval-rule stat
// builders use it so an unreadable listing shows the caveat instead of a bare
// green "passed" — the JSON status is already error via StatusFor, this closes
// the terminal gap. Returns nil when the listing was read (the zero-rules-on-
// Free case is handled separately by renderApprovalRulesTierCaveat).
func approvalRulesUnreadableCaveat(result *control.AnalysisResult) []statLine {
	if result != nil && result.ProtectionData != nil && result.ProtectionData.MRApprovalRulesKnown {
		return nil
	}
	return []statLine{{
		Label: statCaveatPrefix + " Approval rules not evaluated",
		Value: "the approvals API could not be read — token lacks permission, or it requires GitLab Premium/Ultimate",
	}}
}

// variablesUnreadableCaveat returns a single ⚠ caveat stat line when the
// settings-variable listing could not be read (nil VariablesData, or Known
// false from a 401/403/null-project). Both variable-control stat builders use
// it so an unreadable listing shows the caveat instead of a bare green "passed"
// — the JSON status is already error via StatusFor, this closes the terminal
// gap. Returns nil when the listing was read authoritatively.
func variablesUnreadableCaveat(result *control.AnalysisResult) []statLine {
	if result != nil && result.VariablesData != nil && result.VariablesData.Known {
		return nil
	}
	return []statLine{{
		Label: statCaveatPrefix + " Variables not evaluated",
		Value: "CI/CD variables could not be read — token lacks permission or the API returned no data",
	}}
}

// approvalSettingsUnreadableCaveat and mrSettingsUnreadableCaveat are the same
// closing-the-terminal-gap helpers for the two settings-level controls: when
// the payload the control reads was never fetched, StatusFor already reports
// error in JSON, but the terminal would otherwise print a bare green check and
// count it toward the score. The nil checks mirror StatusFor's guards exactly,
// so the two surfaces cannot disagree.
func approvalSettingsUnreadableCaveat(result *control.AnalysisResult) []statLine {
	if result != nil && result.ProtectionData != nil && result.ProtectionData.MRApprovalSettings != nil {
		return nil
	}
	return []statLine{{
		Label: statCaveatPrefix + " Approval settings not evaluated",
		Value: "the approval-settings API could not be read — token lacks permission, or the protection collection did not run",
	}}
}

func mrSettingsUnreadableCaveat(result *control.AnalysisResult) []statLine {
	if result != nil && result.ProtectionData != nil && result.ProtectionData.MRSettings != nil {
		return nil
	}
	return []statLine{{
		Label: statCaveatPrefix + " MR settings not evaluated",
		Value: "the project settings could not be read — token lacks permission, or the protection collection did not run",
	}}
}

// membersUnreadableCaveat returns a single caveat stat line when the member
// listing could not be read (nil MembersData, or Known false from a 403/404,
// the page cap or a degraded snapshot lane). The JSON status is already error
// via StatusFor; this closes the terminal gap so the block never shows a bare
// green pass over counts nobody read. Returns nil when the listing was read.
func membersUnreadableCaveat(result *control.AnalysisResult) []statLine {
	if result != nil && result.MembersData != nil && result.MembersData.Known {
		return nil
	}
	return []statLine{{
		Label: statCaveatPrefix + " Project members not evaluated",
		Value: "the members listing could not be read: token lacks permission, GitLab answered with a server error, the project has more than 2000 members, or the platform could not collect it",
	}}
}

// renderSkippedControlsSummary prints the "Skipped Controls" section: a
// top-level section header followed by each skipped control with its
// skip reason.
func renderSkippedControlsSummary(groups []findingGroup) {
	if len(groups) == 0 {
		return
	}
	printStatusSectionHeader(fmt.Sprintf("Skipped Controls (%d)", len(groups)), "•", colorDim)
	fmt.Println()
	for _, g := range groups {
		reason := g.SkipReason
		if reason == "" {
			reason = "disabled in configuration"
		}
		fmt.Printf("  %s•%s %s %s(%s)%s\n", colorDim, colorReset, g.Title, colorDim, reason, colorReset)
	}
	fmt.Println()
}

// renderFailedControlsSection prints the "Failed Controls" section: a
// top-level section header followed by each failing control in full,
// ordered least-critical first so the worst prints last.
func renderFailedControlsSection(groups []findingGroup) {
	if len(groups) == 0 {
		return
	}
	printStatusSectionHeader(fmt.Sprintf("Failed Controls (%d)", len(groups)), "✗", colorRed)
	fmt.Println()
	for _, g := range groups {
		renderFailedControl(g)
	}
}

// renderFailedControl prints one failing control in full: a compact,
// indented sub-header (no rule lines — those are reserved for the
// top-level section headers so the hierarchy reads section > control),
// the stat block, and the "Findings" listing with severity tag, code,
// message and doc URL. All content is indented one level under the
// control title.
func renderFailedControl(g findingGroup) {
	// The count excludes dismissed findings: they are still listed below
	// (never silently dropped), but they are not part of the live verdict,
	// so "1 finding" must not read as two when one of the two is dismissed.
	n := len(g.Findings) - g.Dismissed
	count := plural(n, "finding", "findings")
	if g.Dismissed > 0 {
		count = fmt.Sprintf("%s, %d dismissed", count, g.Dismissed)
	}
	fmt.Printf("  %s✗%s %s%s%s %s(%s)%s\n", colorRed, colorReset, colorBold, g.Title, colorReset, colorRed, count, colorReset)
	for _, s := range g.Stats {
		fmt.Printf("      %s: %s\n", s.Label, s.Value)
	}
	fmt.Printf("\n      %sFindings:%s\n", colorYellow, colorReset)
	for _, f := range g.Findings {
		renderFindingBlock(os.Stdout, f, "        ", f.Role)
	}
	fmt.Println()
}

// renderFindingBlock prints one finding the way every finding listing in
// the report prints it, indented by indent: the "[sev] [CODE] message"
// line (with the dismissed tag), the role line when there is one, the
// detail lines, the location and the doc URL. The Failed Controls listing
// and the other findings both print through it (renderFailedControl).
func renderFindingBlock(out io.Writer, f detailedFinding, indent, role string) {
	// The registered severity's badge: only the per-control view prints
	// through here, and the contextual report prints its findings at their
	// contextual severity through codeGroupLines instead.
	tag := severityTag(f.Code)
	message := styleChain(sanitizeTerminal(f.Message))
	if f.Dismissed {
		message += " [dismissed on the platform]"
	}
	// Errors discarded: out is the terminal (os.Stdout) or a test buffer.
	_, _ = fmt.Fprintf(out, "%s%s [%s] %s\n", indent, tag, f.Code, message)
	if role != "" {
		_, _ = fmt.Fprintf(out, "%s  %s\n", indent, sanitizeTerminal(role))
	}
	for _, line := range f.DetailLines {
		_, _ = fmt.Fprintf(out, "%s └─ %s\n", indent, sanitizeTerminal(line))
	}
	if f.Location != "" {
		// The bare path is emitted last so VS Code, iTerm
		// and similar tools detect it as a clickable
		// file:line reference and jump straight to the job.
		_, _ = fmt.Fprintf(out, "%s %s↳ at %s%s\n", indent, colorDim, sanitizeTerminal(f.Location), colorReset)
	}
	if f.Inert != "" {
		// Right after the location: the job the finding names cannot run
		// at all, so this path through it is theoretical, not live.
		_, _ = fmt.Fprintf(out, "%s %scannot run: %s%s\n", indent, colorDim, sanitizeTerminal(f.Inert), colorReset)
	}
	if f.GateNote != "" {
		_, _ = fmt.Fprintf(out, "%s %s%s%s\n", indent, colorDim, sanitizeTerminal(f.GateNote), colorReset)
	}
	if f.EventPolicyNote != "" {
		_, _ = fmt.Fprintf(out, "%s %s%s%s\n", indent, colorDim, sanitizeTerminal(f.EventPolicyNote), colorReset)
	}
	if f.DocURL != "" {
		_, _ = fmt.Fprintf(out, "%s %s↳ docs: %s%s\n", indent, colorDim, f.DocURL, colorReset)
	}
}

// findingGroupSeverity tallies the severities of a group's findings from
// their issue codes, the same source of truth the summary table uses.
func findingGroupSeverity(g findingGroup) control.SeverityCounts {
	codes := make([]control.ErrorCode, 0, len(g.Findings))
	for _, f := range g.Findings {
		codes = append(codes, f.Code)
	}
	return control.SeverityCountsFromIssueCodes(codes)
}

// sortFindingGroupsWorstLast orders failing controls least-critical first
// so the control carrying the most critical issues prints last — landing
// next to the terminal prompt where it is seen without scrolling. This is
// the mirror image of the summary table's worst-first ordering, reusing
// the same severity comparison (compareSeverityWorstFirst).
//
// compareSeverityWorstFirst already accounts for issue counts within each
// tier (more criticals is worse, then more highs, …), and every code maps
// to exactly one tier, so a zero result means identical per-tier tallies
// AND identical totals — no separate issue-count tie-break is reachable.
// Equal-severity ties therefore fall through to the title for a stable,
// deterministic order.
func sortFindingGroupsWorstLast(groups []findingGroup) {
	if len(groups) < 2 {
		return
	}
	slices.SortStableFunc(groups, func(a, b findingGroup) int {
		if c := compareSeverityWorstFirst(findingGroupSeverity(a), findingGroupSeverity(b)); c != 0 {
			// compareSeverityWorstFirst returns negative when a is worse;
			// invert so the worse group sorts later (prints last).
			return -c
		}
		return cmp.Compare(a.Title, b.Title)
	})
}

// sanitizeTerminal strips control characters from repo-controlled text before
// it is printed to a terminal. Finding messages, detail lines and locations
// embed data taken from the scanned repository (job names, image refs, script
// lines, file paths); a crafted value could otherwise carry ANSI/OSC escape
// sequences that rewrite the operator's terminal. Tabs become spaces; every
// other control rune (including ESC) is dropped. Ordinary printable text — the
// whole legitimate case — is returned unchanged.
func sanitizeTerminal(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r == '\t' || unicode.IsControl(r) }) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			// drop C0/C1 control runes (incl. ESC) — neutralizes ANSI/OSC injection
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// formatFindingLocation returns the link the terminal should print
// for a finding. Priority:
//  1. f.URL when set — populated by the location linker before
//     rendering, so this is either a remote forge URL (CI / remote-
//     project runs) or an absolute "<path>:<line>" reference (local
//     runs). Both forms turn into a clickable link in VS Code, iTerm
//     and similar terminals.
//  2. The bare "<file>:<line>" string as a last-resort fallback in case
//     the linker did not run (older callers, tests).
//  3. "" when even the file is unknown.
func formatFindingLocation(f opaengine.Finding) string {
	if f.URL != "" {
		return f.URL
	}
	if f.File == "" {
		return ""
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return f.File
}

// detailLinesFromFinding unpacks ISSUE-505 structured reasons into CLI sub-lines.
func detailLinesFromFinding(f opaengine.Finding) []string {
	nested := nestedDetailLines(f)
	if f.Code != string(control.CodeBranchNonCompliant) || f.Data == nil {
		return nested
	}
	raw, ok := f.Data["reasons"]
	if !ok || raw == nil {
		return nested
	}
	lines := reasonsArrayToStrings(raw)
	if len(lines) == 0 {
		return nested
	}
	return append(nested, sortBranchProtectionDetailLines(lines)...)
}

// maxUnexpandedShown caps the unexpanded references the terminal lists
// (spec 2026-10-16 section 7): three lines, then "and N more".
const maxUnexpandedShown = 3

var unexpandedReasonText = map[string]string{
	ir.UnexpandedBudget:      "past the nested resolution budget",
	ir.UnexpandedFetch:       "definition could not be fetched",
	ir.UnexpandedExpression:  "named by an expression",
	ir.UnexpandedAPIDisabled: "GitHub API unavailable",
}

// renderUnexpandedActions prints the references the nested resolution
// could not expand, after the warnings.
func renderUnexpandedActions(out io.Writer, list []ir.UnexpandedAction) {
	if len(list) == 0 {
		return
	}
	noun := "references"
	if len(list) == 1 {
		noun = "reference"
	}
	_, _ = fmt.Fprintf(out, "\n  %s%d action %s could not be expanded:%s\n", colorYellow, len(list), noun, colorReset)
	for i, u := range list {
		if i == maxUnexpandedShown {
			_, _ = fmt.Fprintf(out, "    and %d more\n", len(list)-maxUnexpandedShown)
			break
		}
		label := u.Uses
		if len(u.Via) > 0 {
			label += " via " + ir.ViaText(u.Via)
		}
		_, _ = fmt.Fprintf(out, "    %s (%s)\n", styleChain(sanitizeTerminal(label)), unexpandedReasonText[u.Reason])
	}
}

// nestedDetailLines are the lines a nested finding adds under its message
// (spec section 6): the user's step, the container line, and the nested
// fix when its code has one and the chain starts at a remote reference
// (under a local composite the control's own fix applies). nil for a
// direct finding.
func nestedDetailLines(f opaengine.Finding) []string {
	definedIn, _ := f.Data["definedIn"].(string)
	if definedIn == "" {
		return nil
	}
	var out []string
	if f.File != "" {
		loc := reportFilePath(f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		out = append(out, "pulled in by your step at "+loc)
	}
	if repo, ref, file, line, ok := ir.SplitDefinedIn(definedIn); ok {
		where := "this repository"
		if repo != "" {
			where = repo + "@" + ref
		}
		out = append(out, fmt.Sprintf("defined in %s, %s line %d", where, file, line))
	}
	if info := control.LookupCode(control.ErrorCode(f.Code)); info != nil && info.NestedRemediation != "" && control.NestedRemediationApplies(reasonsArrayToStrings(f.Data["via"])) {
		// When the message already closes on the nested fix
		// (control.NestedFixMessages), the So line the message half feeds
		// prints it, so the fix line would repeat it (spec section 6,
		// maintainer review of PR 549). It stays for a code whose message
		// half is a consequence or that has no dash.
		if fix := remediationFix(info.RemediationFor(true)); !strings.HasSuffix(f.Message, consequenceDash+fix) {
			out = append(out, "fix: "+fix)
		}
	}
	return out
}

func reasonsArrayToStrings(raw interface{}) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// sortBranchProtectionDetailLines applies a stable product order (force push,
// code owner, then other reasons lexicographically).
func sortBranchProtectionDetailLines(lines []string) []string {
	if len(lines) < 2 {
		return lines
	}
	out := slices.Clone(lines)
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(
			cmp.Compare(branchProtectionDetailRank(a), branchProtectionDetailRank(b)),
			cmp.Compare(a, b),
		)
	})
	return out
}

func branchProtectionDetailRank(s string) int {
	switch {
	case strings.HasPrefix(s, "Force push"):
		return 0
	case strings.HasPrefix(s, "Code owner"):
		return 1
	case strings.HasPrefix(s, "Merge access level"):
		return 2
	case strings.HasPrefix(s, "Push access level"):
		return 3
	default:
		return 50
	}
}

// sortBranchProtectionFindingsForDisplay prints ISSUE-505 before ISSUE-501 so the
// protected-but-misconfigured branch appears above plain unprotected branches.
func sortBranchProtectionFindingsForDisplay(findings []opaengine.Finding) {
	if len(findings) < 2 {
		return
	}
	rank := func(code string) int {
		switch code {
		case "ISSUE-505":
			return 0
		case "ISSUE-501":
			return 1
		default:
			return 10
		}
	}
	slices.SortFunc(findings, func(a, b opaengine.Finding) int {
		return cmp.Or(
			cmp.Compare(rank(a.Code), rank(b.Code)),
			cmp.Compare(a.Job, b.Job),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

// appendExempted adds the statExempted line naming each exempted item
// (an exempt image on a forbidden tag, an accepted-risk job) once, sorted,
// when there is one.
func appendExempted(lines []statLine, refs []string) []statLine {
	if len(refs) == 0 {
		return lines
	}
	refs = slices.Clone(refs)
	slices.Sort(refs)
	return append(lines, statLine{Label: statExempted, Value: strings.Join(slices.Compact(refs), ", ")})
}

// buildGitLabControlStats returns the legacy aggregated metrics that
// the v0.2.x analyzer printed under each control header — the
// "Total Images: 9 / Authorized: 9 / Unauthorized: 0" block. The
// Rego engine emits findings only, so we recompute the totals here
// from the IR data still attached to AnalysisResult, the user
// configuration (for "checked-list" sizes), and the per-control
// findings list (for denominators and code-specific counts such as
// ISSUE-102 / ISSUE-505). Each control name matches the entry
// registered by control.GitLabControls().
// buildGitHubControlStats produces the per-control stats block for
// the GitHub renderer using the pre-aggregated GitHubAnalysisStats
// computed by control.AggregateGitHubStats. Mirrors the GitLab
// equivalent — same Label/Value shape rendered identically by
// renderFindingGroups.
func buildGitHubControlStats(controlName string, stats *control.GitHubAnalysisStats, findings []opaengine.Finding) []statLine {
	if stats == nil {
		return nil
	}
	switch controlName {
	case "containerImageMustNotUseForbiddenTags":
		notPinned := stats.ImagesTotal - stats.ImagesPinnedByDigest - stats.ImagesExemptUnpinned
		if notPinned < 0 {
			notPinned = 0
		}
		return appendExempted([]statLine{
			{Label: statTotalImages, Value: fmt.Sprintf("%d", stats.ImagesTotal)},
			{Label: "Pinned By Digest", Value: fmt.Sprintf("%d", stats.ImagesPinnedByDigest)},
			{Label: "Not Pinned By Digest", Value: fmt.Sprintf("%d", notPinned)},
			{Label: "Using Forbidden Tags", Value: fmt.Sprintf("%d", stats.ImagesUsingForbidden)},
		}, stats.ImagesExempted)
	case "actionsMustBePinnedByCommitSha":
		immutable := len(stats.ActionRefsImmutableRelease)
		locked := len(stats.ActionRefsWorkflowLockfile)
		pinned := stats.ActionRefsTotal - stats.ActionRefsUnpinned - immutable - locked
		if pinned < 0 {
			pinned = 0
		}
		lines := []statLine{
			{Label: "Total Action Refs", Value: fmt.Sprintf("%d", stats.ActionRefsTotal+stats.ActionRefsExempt)},
			{Label: "Pinned By SHA", Value: fmt.Sprintf("%d", pinned)},
			{Label: statPinnedByImmutableRelease, Value: fmt.Sprintf("%d", immutable)},
		}
		if stats.WorkflowLockfilePath != "" {
			lines = append(lines, statLine{Label: statPinnedByWorkflowLockfile, Value: fmt.Sprintf("%d", locked)})
		}
		lines = append(lines,
			statLine{Label: "Not Pinned By SHA", Value: fmt.Sprintf("%d", stats.ActionRefsUnpinned)},
			statLine{Label: "Trusted-Owner Exempt", Value: fmt.Sprintf("%d", stats.ActionRefsExempt)},
		)
		if stats.WorkflowLockfilePath != "" {
			lines = append(lines, statLine{Label: statWorkflowLockfile, Value: fmt.Sprintf(
				"%s locks %d step reference(s); reusable workflow calls are not covered by lockfiles and still need a commit SHA",
				stats.WorkflowLockfilePath, locked)})
		}
		if immutable > 0 {
			refs := make([]string, 0, immutable)
			for _, r := range stats.ActionRefsImmutableRelease {
				refs = append(refs, r.Uses)
			}
			slices.Sort(refs)
			lines = append(lines, statLine{Label: statImmutableReleaseRefs, Value: strings.Join(slices.Compact(refs), ", ")})
		}
		return lines
	case "githubActionMustComeFromAuthorizedSources":
		// findings is the per-control list (one per unauthorized ref,
		// including job-level reusable-workflow calls). Authorized =
		// total in-scope refs minus the flagged ones.
		total := stats.ActionRefsTotal + stats.ActionRefsExempt
		unauthorized := len(findings)
		authorized := total - unauthorized
		if authorized < 0 {
			authorized = 0
		}
		return []statLine{
			{Label: "Total Action Refs", Value: fmt.Sprintf("%d", total)},
			{Label: "Authorized", Value: fmt.Sprintf("%d", authorized)},
			{Label: "Unauthorized", Value: fmt.Sprintf("%d", unauthorized)},
		}
	case "securityJobsMustNotBeWeakened":
		return []statLine{
			{Label: "Security Jobs Found", Value: fmt.Sprintf("%d", stats.SecurityJobsTotal)},
			{Label: "Weakened Jobs", Value: fmt.Sprintf("%d", stats.SecurityJobsWeakened)},
		}
	case "pipelineMustNotUseDockerInDocker":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", stats.JobsTotal)},
			{Label: "DinD Services Found", Value: fmt.Sprintf("%d", stats.JobsWithDinD)},
			{Label: "Insecure Daemon Config", Value: fmt.Sprintf("%d", stats.JobsWithInsecureDaemon)},
		}
	case "pipelineMustNotExecuteUnverifiedScripts":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", stats.JobsTotal)},
			{Label: statScriptLinesChecked, Value: fmt.Sprintf("%d", stats.ScriptLinesTotal)},
			{Label: "Unverified Scripts", Value: fmt.Sprintf("%d", stats.UnverifiedScriptsFound)},
		}
	case "reusableWorkflowsMustNotInheritSecrets":
		return []statLine{
			{Label: "Reusable Workflow Calls", Value: fmt.Sprintf("%d", stats.ReusableCalls)},
			{Label: "With secrets: inherit", Value: fmt.Sprintf("%d", stats.ReusableCallsSecretsInherit)},
		}
	case "workflowMustNotInjectUserInputInScripts":
		return []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: statScriptLinesChecked, Value: fmt.Sprintf("%d", stats.ScriptLinesTotal)},
		}
	case "workflowMustNotWriteUntrustedContentToGitHubEnv":
		return []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: statScriptLinesChecked, Value: fmt.Sprintf("%d", stats.ScriptLinesTotal)},
		}
	case "workflowMustNotExportEntireSecretsContext":
		return []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
		}
	case "workflowMustNotUseDangerousTriggers":
		return []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: "Using Dangerous Triggers", Value: fmt.Sprintf("%d", stats.WorkflowsWithDangerousTrigger)},
		}
	case "checkoutMustNotPersistCredentials":
		return []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
		}
	case "workflowsMustDeclarePermissions":
		withPerms := stats.WorkflowsTotal - stats.WorkflowsMissingPermissions
		if withPerms < 0 {
			withPerms = 0
		}
		return []statLine{
			{Label: "Total Workflows", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: "With permissions block", Value: fmt.Sprintf("%d", withPerms)},
			{Label: "Missing permissions block", Value: fmt.Sprintf("%d", stats.WorkflowsMissingPermissions)},
		}
	case "workflowsMustBeValid":
		// WorkflowsTotal dedupes on workflow name and includes reusable
		// callees (control/github_stats.go), so it is not a file count;
		// read the two counters straight, with no sum pretending to be
		// one (#517 fix round 1, Minor 2).
		return []statLine{
			{Label: "Workflows parsed", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: "Invalid workflow files", Value: fmt.Sprintf("%d", stats.WorkflowFilesInvalid)},
		}
	case "workflowMustNotGrantPermissionsWriteAll":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", stats.JobsTotal)},
			{Label: "Jobs With write-all", Value: fmt.Sprintf("%d", stats.JobsWithWriteAll)},
		}
	case "externalRefsMustNotCollide":
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", stats.ActionRefsTotal+stats.ActionRefsExempt)},
			{Label: "Ambiguous Refs Found", Value: fmt.Sprintf("%d", stats.ActionRefsAmbiguous)},
		}
	case "actionsMustNotBeArchived":
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", stats.ActionRefsTotal+stats.ActionRefsExempt)},
			{Label: "Archived Refs Found", Value: fmt.Sprintf("%d", stats.ActionRefsArchived)},
		}
	case "actionRefsMustExistUpstream":
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", stats.ActionRefsTotal+stats.ActionRefsExempt)},
			{Label: "Impostor Refs Found", Value: fmt.Sprintf("%d", stats.ActionRefsAbsentUpstream)},
		}
	case "actionsMustNotCarryKnownCVEs":
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", stats.ActionRefsTotal+stats.ActionRefsExempt)},
			{Label: "Refs With Advisories", Value: fmt.Sprintf("%d", stats.ActionRefsVulnerable)},
		}
	case "actionsMustNotExecuteMutableRemoteCode":
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", stats.ActionRefsTotal)},
			{Label: "Mutable Remote Exec Found", Value: fmt.Sprintf("%d", len(findings))},
		}
	case "untrustedTriggersMustNotWriteCache":
		lines := []statLine{
			{Label: "Workflows Scanned", Value: fmt.Sprintf("%d", stats.WorkflowsTotal)},
			{Label: "Jobs Granted Cache Write On Untrusted Triggers", Value: fmt.Sprintf("%d", len(findings))},
		}
		if len(stats.CacheWriteExempted) == 0 {
			return lines
		}
		lines = appendExempted(lines, stats.CacheWriteExempted)
		lines[len(lines)-1].Value += " (accepted risk: cache write granted on an untrusted trigger)"
		return lines
	case "pipelineMustNotEnableDebugTrace":
		return []statLine{
			{Label: statVariablesChecked, Value: fmt.Sprintf("%d", stats.VariableBindingsTotal)},
			{Label: "Forbidden Found", Value: fmt.Sprintf("%d", stats.DebugTraceFound)},
		}
	case "mise-en-place":
		return packageManagersStatLines(stats.MiseConfigsTotal, stats.MiseToolsTotal, len(findings))
	case "branchMustBeProtected":
		unprotectedMatched := stats.BranchesMatched - stats.BranchesProtected
		if unprotectedMatched < 0 {
			unprotectedMatched = 0
		}
		lines := []statLine{
			{Label: "Total Branches", Value: fmt.Sprintf("%d", stats.BranchesTotal)},
			{Label: "Branches to Protect", Value: fmt.Sprintf("%d", stats.BranchesMatched)},
			{Label: "Protected", Value: fmt.Sprintf("%d", stats.BranchesProtected)},
			{Label: "Unprotected (matched)", Value: fmt.Sprintf("%d", unprotectedMatched)},
		}
		// Surface partial-evaluation when /branches/{name}/protection
		// 403'd (token lacked Administration:Read). Without this line
		// the section header shows "100.0% compliant" while ISSUE-505
		// silently abstained — exactly the silent-success-on-
		// incomplete-data footgun we want to avoid.
		if stats.BranchesProtectionDetailsUnknown > 0 {
			lines = append(lines, statLine{
				Label: "⚠ Force-push & code-owner rules",
				Value: fmt.Sprintf("skipped on %d branch(es) — token lacks Administration:Read", stats.BranchesProtectionDetailsUnknown),
			})
		}
		return lines
	case "jobsMustRunOnAuthorizedRunners":
		return runnerRuleStats(findings)
	}
	return nil
}

func buildGitLabControlStats(controlName string, result *control.AnalysisResult, pc *configuration.PlumberConfig, findings []opaengine.Finding) []statLine {
	if result == nil {
		return nil
	}
	findingsCount := len(findings)
	jobTotal := uint(0)
	if result.PipelineOriginMetrics != nil {
		jobTotal = result.PipelineOriginMetrics.JobTotal
	}
	switch controlName {
	case "containerImageMustNotUseForbiddenTags":
		// Two distinct user intents share this control: forbid mutable
		// tags, OR require a digest pin. The pin-by-digest variant
		// counts how many images carry an OCI digest reference (any
		// algorithm — sha256, sha512, …).
		// These counts are computed in Go, independently of the findings, so
		// they have to make the SAME abstention the rules make. An image
		// whose reference never resolved to a literal is not pinned and not
		// unpinned - the digest, like the registry and the tag, was parsed
		// out of placeholder text. Counting it under "Not Pinned By Digest"
		// while the rule emits no finding for it makes the table and the
		// findings contradict each other, and counting it as pinned is a
		// false green.
		// An exempt image is the same kind of abstention: neither rule
		// judges it, so an unpinned one is not "Not Pinned By Digest".
		var forbiddenTags, exemptImages []string
		if pc != nil {
			if c := pc.ControlsFor("gitlab").ContainerImageMustNotUseForbiddenTags; c != nil {
				forbiddenTags, exemptImages = c.Tags, c.ExemptImages
			}
		}
		total := 0
		pinned := 0
		unresolved := 0
		exemptUnpinned := 0
		var exempted []string
		if result.PipelineImageData != nil {
			total = len(result.PipelineImageData.Images)
			for _, img := range result.PipelineImageData.Images {
				if img.Unresolved {
					unresolved++
					continue
				}
				hasDigest := utils.HasDigestPin(img.Link)
				if hasDigest {
					pinned++
				}
				if !utils.ImageExempt(exemptImages, forbiddenTags, img.Registry, img.Name, img.Tag) {
					continue
				}
				if !hasDigest {
					exemptUnpinned++
				}
				exempted = append(exempted, img.Link)
			}
		}
		notPinned := total - pinned - unresolved - exemptUnpinned
		if notPinned < 0 {
			notPinned = 0
		}
		usingForbidden := 0
		for _, f := range findings {
			if f.Code == string(control.CodeImageForbiddenTag) {
				usingForbidden++
			}
		}
		lines := []statLine{
			{Label: statTotalImages, Value: fmt.Sprintf("%d", total)},
		}
		if pc != nil && pc.ControlsFor("gitlab").ContainerImageMustNotUseForbiddenTags.IsPinnedByDigestRequired() {
			lines = append(lines,
				statLine{Label: "Pinned By Digest", Value: fmt.Sprintf("%d", pinned)},
				statLine{Label: "Not Pinned By Digest", Value: fmt.Sprintf("%d", notPinned)},
			)
		}
		lines = append(lines, statLine{Label: "Using Forbidden Tags", Value: fmt.Sprintf("%d", usingForbidden)})
		if unresolved > 0 {
			lines = append(lines, statLine{Label: statUnresolvedImageRefs, Value: fmt.Sprintf("%d", unresolved)})
		}
		return appendExempted(lines, exempted)
	case "containerImageMustComeFromAuthorizedSources":
		// authorized is derived by subtraction, so anything the rule
		// abstained on lands in it by default. An image whose reference
		// never resolved would therefore be reported as coming from an
		// authorized source - the exact false green the abstention exists to
		// avoid - unless it is subtracted out here too.
		total := 0
		unresolved := 0
		if result.PipelineImageMetrics != nil {
			total = int(result.PipelineImageMetrics.Total)
		}
		if result.PipelineImageData != nil {
			for _, img := range result.PipelineImageData.Images {
				if img.Unresolved {
					unresolved++
				}
			}
		}
		unauthorized := findingsCount
		authorized := total - unauthorized - unresolved
		if authorized < 0 {
			authorized = 0
		}
		lines := []statLine{
			{Label: statTotalImages, Value: fmt.Sprintf("%d", total)},
			{Label: "Authorized", Value: fmt.Sprintf("%d", authorized)},
			{Label: "Unauthorized", Value: fmt.Sprintf("%d", unauthorized)},
		}
		if unresolved > 0 {
			lines = append(lines, statLine{Label: statUnresolvedImageRefs, Value: fmt.Sprintf("%d", unresolved)})
		}
		return lines
	case "componentMustComeFromAuthorizedSources":
		unauthorized := findingsCount
		total, authorized := componentSourceCounts(result, unauthorized)
		return []statLine{
			{Label: "Total Components", Value: fmt.Sprintf("%d", total)},
			{Label: "Authorized", Value: fmt.Sprintf("%d", authorized)},
			{Label: "Unauthorized", Value: fmt.Sprintf("%d", unauthorized)},
		}
	case "functionMustComeFromAuthorizedSources":
		unauthorized := findingsCount
		total, authorized, deprecated := functionSourceCounts(result, unauthorized)
		return []statLine{
			{Label: "Total Functions", Value: fmt.Sprintf("%d", total)},
			{Label: "Authorized", Value: fmt.Sprintf("%d", authorized)},
			{Label: "Unauthorized", Value: fmt.Sprintf("%d", unauthorized)},
			{Label: "Deprecated", Value: fmt.Sprintf("%d", deprecated)},
		}
	case "pipelineMustNotIncludeHardcodedJobs":
		total := uint(0)
		hardcoded := uint(0)
		if result.PipelineOriginMetrics != nil {
			total = result.PipelineOriginMetrics.JobTotal
			hardcoded = result.PipelineOriginMetrics.JobHardcoded
		}
		return []statLine{
			{Label: "Total Jobs", Value: fmt.Sprintf("%d", total)},
			{Label: "Hardcoded Jobs", Value: fmt.Sprintf("%d", hardcoded)},
		}
	case "externalRefsMustNotCollide":
		// Cross-provider control: GitHub counts action refs, GitLab counts
		// external includes. Branch on which collector populated the result.
		if result.GitHubStats != nil {
			return []statLine{
				{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", result.GitHubStats.ActionRefsTotal)},
				{Label: "Ambiguous Refs Found", Value: fmt.Sprintf("%d", findingsCount)},
			}
		}
		return []statLine{
			{Label: "Total Includes", Value: fmt.Sprintf("%d", _externalIncludeCount(result))},
			{Label: "Ambiguous Refs Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "includesMustBeUpToDate":
		// _externalIncludeCount strips the project's own pseudo-origin
		// and the FromPlumber injection so "Total Includes" lines up
		// with the count of *external* includes the v0.2.x analyzer
		// reported.
		total := _externalIncludeCount(result)
		outdated := uint(0)
		if result.PipelineOriginMetrics != nil {
			outdated = result.PipelineOriginMetrics.OriginOutdated
		}
		return []statLine{
			{Label: "Total Includes", Value: fmt.Sprintf("%d", total)},
			{Label: "Outdated", Value: fmt.Sprintf("%d", outdated)},
		}
	case "includesMustNotUseForbiddenVersions":
		total := _externalIncludeCount(result)
		authorized := total - findingsCount
		if authorized < 0 {
			authorized = 0
		}
		return []statLine{
			{Label: "Total Includes", Value: fmt.Sprintf("%d", total)},
			{Label: "Using Authorized Versions", Value: fmt.Sprintf("%d", authorized)},
			{Label: "Using Forbidden Versions", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "pipelineMustNotEnableDebugTrace":
		// "Variables Checked" mirrors v0.2.x: the total number of
		// variable bindings the analyzer scanned across every job and
		// the pipeline globals — not the size of the forbidden list.
		// On a 27-job pipeline this lands around 50–60 because
		// imported security templates each carry their own set.
		// GitHub workflows don't have GitLab's globals/Origins
		// machinery — the merged workflow/job/step `env:` lives on
		// each Job.Variables — so sum those for the GitHub path.
		var checked int
		if result.GitHubPipeline != nil {
			for _, j := range result.GitHubPipeline.Jobs {
				checked += len(j.Variables)
			}
		} else {
			checked = _countAllVariableBindings(result)
		}
		return []statLine{
			{Label: statVariablesChecked, Value: fmt.Sprintf("%d", checked)},
			{Label: "Forbidden Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "pipelineMustNotOverrideJobVariables":
		// Override checks only apply to bindings authored by the
		// project (globals + hardcoded jobs); imported components
		// legitimately set their own. Mirror that scope here so
		// "Variables Checked" matches the count actually scanned.
		return []statLine{
			{Label: statVariablesChecked, Value: fmt.Sprintf("%d", _countProjectAuthoredVariables(result))},
			{Label: "Overridden Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "pipelineMustNotUseUnsafeVariableExpansion":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", jobTotal)},
			{Label: statScriptLinesChecked, Value: fmt.Sprintf("%d", _countScriptLines(result))},
			{Label: "Unsafe Expansions", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "pipelineMustNotExecuteUnverifiedScripts":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", jobTotal)},
			{Label: statScriptLinesChecked, Value: fmt.Sprintf("%d", _countScriptLines(result))},
			{Label: "Unverified Scripts", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "securityJobsMustNotBeWeakened":
		// Stable's "Security Jobs Found" counts how many of the merged
		// jobs match a configured security pattern — a context-rich
		// denominator for "0 weakened" findings: 0/14 reads very
		// differently from 0/0.
		return []statLine{
			{Label: "Security Jobs Found", Value: fmt.Sprintf("%d", _countSecurityJobs(result, pc))},
			{Label: "Weakened Jobs", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "pipelineMustIncludeComponent":
		var resolved [][]string
		if pc != nil && pc.ControlsFor("gitlab").PipelineMustIncludeComponent != nil {
			if g, err := pc.ControlsFor("gitlab").PipelineMustIncludeComponent.GetResolvedRequiredGroups(); err == nil {
				resolved = g
			}
		}
		return requirementGroupStats(resolved, result, "component")
	case "pipelineMustIncludeTemplate":
		var resolved [][]string
		if pc != nil && pc.ControlsFor("gitlab").PipelineMustIncludeTemplate != nil {
			if g, err := pc.ControlsFor("gitlab").PipelineMustIncludeTemplate.GetResolvedRequiredGroups(); err == nil {
				resolved = g
			}
		}
		return requirementGroupStats(resolved, result, "template")
	case "mise-en-place":
		var m *ir.MiseScan
		if result.Pipeline != nil {
			m = result.Pipeline.Mise
		}
		configs, tools := control.MiseTotals(m)
		return packageManagersStatLines(configs, tools, findingsCount)
	case "pipelineMustNotUseDockerInDocker":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", jobTotal)},
			{Label: "DinD Services Found", Value: fmt.Sprintf("%d", _countDinDServices(result))},
			{Label: "Insecure Daemon Config", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "workflowMustIncludeRequiredActions":
		var resolved [][]string
		if pc != nil && pc.ControlsFor("github").WorkflowMustIncludeRequiredActions != nil {
			if g, err := pc.ControlsFor("github").WorkflowMustIncludeRequiredActions.GetResolvedRequiredGroups(); err == nil {
				resolved = g
			}
		}
		satisfied := countSatisfiedRequiredActionGroups(resolved, result)
		return []statLine{
			{Label: statRequirementGroups, Value: fmt.Sprintf("%d", len(resolved))},
			{Label: statSatisfiedGroups, Value: fmt.Sprintf("%d", satisfied)},
		}
	case "workflowMustNotGrantPermissionsWriteAll":
		return []statLine{
			{Label: statJobsChecked, Value: fmt.Sprintf("%d", jobTotal)},
			{Label: "Jobs With write-all", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "actionsMustNotBeArchived":
		actionRefs := 0
		if result.GitHubStats != nil {
			actionRefs = result.GitHubStats.ActionRefsTotal
		}
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", actionRefs)},
			{Label: "Archived Refs Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "actionRefsMustExistUpstream":
		actionRefs := 0
		if result.GitHubStats != nil {
			actionRefs = result.GitHubStats.ActionRefsTotal
		}
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", actionRefs)},
			{Label: "Impostor Refs Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "actionsMustNotCarryKnownCVEs":
		actionRefs := 0
		if result.GitHubStats != nil {
			actionRefs = result.GitHubStats.ActionRefsTotal
		}
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", actionRefs)},
			{Label: "Refs With Advisories", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "actionsMustNotExecuteMutableRemoteCode":
		actionRefs := 0
		if result.GitHubStats != nil {
			actionRefs = result.GitHubStats.ActionRefsTotal
		}
		return []statLine{
			{Label: statActionRefsChecked, Value: fmt.Sprintf("%d", actionRefs)},
			{Label: "Mutable Remote Exec Found", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "mergeRequestApprovalRulesMustRequireMinimumApprovals":
		if lines := approvalRulesUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "Rules Below Minimum", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "mergeRequestApprovalRulesMustCoverAllProtectedBranches":
		if lines := approvalRulesUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "All-Branches Rule Missing", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "cicdVariablesMustBeProtected":
		if lines := variablesUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "Variables Checked", Value: fmt.Sprintf("%d", len(result.VariablesData.Variables))},
			{Label: "Unprotected Variables", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "cicdVariablesMustBeMasked":
		if lines := variablesUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "Variables Checked", Value: fmt.Sprintf("%d", len(result.VariablesData.Variables))},
			{Label: "Unmasked Variables", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "mergeRequestApprovalSettingsMustBeCompliant":
		if lines := approvalSettingsUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "Non-Compliant Approval Settings", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "mergeRequestSettingsMustBeCompliant":
		if lines := mrSettingsUnreadableCaveat(result); lines != nil {
			return lines
		}
		return []statLine{
			{Label: "Non-Compliant MR Settings", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "numberOfProjectMembersMustRespectQuota":
		if lines := membersUnreadableCaveat(result); lines != nil {
			return lines
		}
		c := result.MembersData.Counts
		return []statLine{
			{Label: "Owners", Value: fmt.Sprintf("%d", c.Owners)},
			{Label: "Maintainers", Value: fmt.Sprintf("%d", c.Maintainers)},
			{Label: "Developers", Value: fmt.Sprintf("%d", c.Developers)},
			{Label: "Total Members", Value: fmt.Sprintf("%d", c.Total)},
			{Label: "Roles Out Of Quota", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "branchMustBeProtected":
		total, toProtect, protected, unprotected := _branchProtectionCounts(result, pc)
		nonCompliant := 0
		for _, f := range findings {
			if f.Code == string(control.CodeBranchNonCompliant) {
				nonCompliant++
			}
		}
		return []statLine{
			{Label: "Total Branches", Value: fmt.Sprintf("%d", total)},
			{Label: "Branches to Protect", Value: fmt.Sprintf("%d", toProtect)},
			{Label: "Protected Branches", Value: fmt.Sprintf("%d", protected)},
			{Label: "Unprotected", Value: fmt.Sprintf("%d", unprotected)},
			{Label: "Non-Compliant", Value: fmt.Sprintf("%d", nonCompliant)},
		}
	case "projectMustHaveSecurityPolicySource":
		return []statLine{
			{Label: "Security Policy Not Linked", Value: fmt.Sprintf("%d", findingsCount)},
		}
	case "jobsMustRunOnAuthorizedRunners":
		return runnerRuleStats(findings)
	}
	return nil
}

// renderSecurityPolicyTierCaveat prints a caveat when the security-policy
// control flagged a project with no policy project linked: the feature requires
// GitLab Ultimate, and a non-Ultimate project cannot link one, so the failure
// may be a tier limitation rather than a real misconfiguration (see
// AnalysisResult.SecurityPolicyTierCaveat). No-op otherwise.
func renderSecurityPolicyTierCaveat(result *control.AnalysisResult) {
	if result == nil || !result.SecurityPolicyTierCaveat {
		return
	}
	fmt.Println()
	fmt.Printf("  %s⚠ Security policies are a GitLab Ultimate feature, and no policy project is linked.%s\n", colorYellow, colorReset)
	fmt.Printf("    %s•%s If this project isn't on GitLab Ultimate it can't link one, so disable this control. If it is, link the expected security policy project to satisfy the check.\n", colorYellow, colorReset)
}

// _countScriptLines walks the merged GitLab CI conf and totals every
// script line declared on every job (script, before_script,
// after_script). Used as the "Script Lines Checked" denominator
// printed under script-scanning controls. The merged conf may be
// produced by either yaml.v2 (which yields `map[interface{}]any` for
// nested maps) or yaml.v3 (`map[string]any`); accept both shapes.
func _countScriptLines(result *control.AnalysisResult) int {
	if result == nil || result.PipelineImageData == nil || result.PipelineImageData.MergedConf == nil {
		return 0
	}
	total := 0
	for name, raw := range result.PipelineImageData.MergedConf.GitlabJobs {
		if gitlab.IsHiddenJob(name) {
			continue
		}
		for _, key := range []string{"script", "before_script", "after_script"} {
			switch v := _readMapKey(raw, key).(type) {
			case string:
				if v != "" {
					total++
				}
			case []interface{}:
				total += len(v)
			}
		}
	}
	return total
}

// _externalIncludeCount returns the number of include origins, matching
// the v0.3.0 "Total Includes" denominator. The project's own jobs
// surface as `hardcoded` and are excluded; everything else is an
// include (component / template / local / remote / project, with
// `project` being an external `include: project:` reference, not the
// root .gitlab-ci.yml). FromPlumber origins are real includes too and
// stay counted.
func _externalIncludeCount(result *control.AnalysisResult) int {
	if result == nil || result.PipelineOriginData == nil {
		return 0
	}
	count := 0
	for i := range result.PipelineOriginData.Origins {
		o := &result.PipelineOriginData.Origins[i]
		if o.OriginType == "" || o.OriginType == "hardcoded" {
			continue
		}
		count++
	}
	return count
}

// _countProjectAuthoredVariables counts variable bindings the project
// owns: pipeline-level globals plus any job whose origin is the
// project's own .gitlab-ci.yml (originType == "project" or hardcoded).
// Imported component / template jobs are excluded — those bindings
// belong to upstream and the user cannot remove them. Hidden jobs are
// excluded too, although ISSUE-205 reads them: what a template gives to a
// job that runs is already counted there, and an unused one is not checked.
func _countProjectAuthoredVariables(result *control.AnalysisResult) int {
	if result == nil || result.PipelineImageData == nil || result.PipelineImageData.MergedConf == nil {
		return 0
	}
	total := 0
	if g := result.PipelineImageData.MergedConf.GlobalVariables; g != nil {
		total += len(g)
	}
	if result.PipelineOriginData == nil || result.PipelineOriginData.JobMap == nil {
		return total
	}
	hardcoded := result.PipelineOriginData.JobHardcodedMap
	for name, raw := range result.PipelineImageData.MergedConf.GitlabJobs {
		// Only count jobs the user authors directly; imported
		// component / template variables fall outside this control's
		// scope (see ISSUE-205 rule guard).
		if hardcoded == nil || !hardcoded[name] || gitlab.IsHiddenJob(name) {
			continue
		}
		v := _readMapKey(raw, "variables")
		switch m := v.(type) {
		case map[string]interface{}:
			total += len(m)
		case map[interface{}]interface{}:
			total += len(m)
		}
	}
	return total
}

// _countAllVariableBindings totals every distinct (job, variable)
// binding the analyzer can see, plus pipeline-level globals. The
// merged conf is the source of truth — it materialises variables
// inherited from imported components/templates that the IR Job map
// flattens away.
func _countAllVariableBindings(result *control.AnalysisResult) int {
	if result == nil || result.PipelineImageData == nil || result.PipelineImageData.MergedConf == nil {
		return 0
	}
	total := 0
	for name, raw := range result.PipelineImageData.MergedConf.GitlabJobs {
		if gitlab.IsHiddenJob(name) {
			continue
		}
		v := _readMapKey(raw, "variables")
		switch m := v.(type) {
		case map[string]interface{}:
			total += len(m)
		case map[interface{}]interface{}:
			total += len(m)
		}
	}
	if g := result.PipelineImageData.MergedConf.GlobalVariables; g != nil {
		total += len(g)
	}
	return total
}

// _countSecurityJobs walks the merged conf and counts how many job
// names match a configured security-job pattern. When the user has
// not customised the patterns, fall back to the conventional GitLab
// security-template suffixes (-sast, secret_detection, dependency-
// scanning, container-scanning, license-scanning, dast).
func _countSecurityJobs(result *control.AnalysisResult, pc *configuration.PlumberConfig) int {
	if result == nil || result.PipelineImageData == nil || result.PipelineImageData.MergedConf == nil {
		return 0
	}
	patterns := []string{}
	if pc != nil && pc.ControlsFor("gitlab").SecurityJobsMustNotBeWeakened != nil {
		patterns = pc.ControlsFor("gitlab").SecurityJobsMustNotBeWeakened.SecurityJobPatterns
	}
	if len(patterns) == 0 {
		patterns = []string{
			"*-sast", "*sast*", "secret_detection", "secret-detection",
			"dependency_scanning", "dependency-scanning",
			"container_scanning", "container-scanning",
			"license_scanning", "license-scanning",
			"dast", "*dast*",
		}
	}
	count := 0
	for name := range result.PipelineImageData.MergedConf.GitlabJobs {
		if !gitlab.IsHiddenJob(name) && _matchesAnyGlob(name, patterns) {
			count++
		}
	}
	return count
}

// _matchesAnyGlob is a tiny wildcard matcher (only '*' is meaningful)
// so we stay free of an external glob dependency in the renderer.
func _matchesAnyGlob(name string, patterns []string) bool {
	for _, p := range patterns {
		if _globMatch(p, name) {
			return true
		}
	}
	return false
}

func _globMatch(pattern, name string) bool {
	// Trivial cases with no wildcard: exact match.
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	parts := strings.Split(pattern, "*")
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(name[pos:], part)
		if idx < 0 {
			return false
		}
		// First non-empty part must anchor at start unless the pattern
		// began with '*'.
		if i == 0 && idx != 0 && !strings.HasPrefix(pattern, "*") {
			return false
		}
		pos += idx + len(part)
	}
	// Last non-empty part must anchor at end unless pattern ended in '*'.
	if !strings.HasSuffix(pattern, "*") && pos != len(name) {
		return false
	}
	return true
}

// _branchProtectionCounts mirrors v0.2.x: walks every detected branch
// against the user policy patterns and the upstream protection rules,
// returning Total / ToProtect / Protected / Unprotected.
func _branchProtectionCounts(result *control.AnalysisResult, pc *configuration.PlumberConfig) (total, toProtect, protected, unprotected int) {
	if result == nil || result.ProtectionData == nil {
		return 0, 0, 0, 0
	}
	branches := result.ProtectionData.Branches
	total = len(branches)
	if pc == nil || pc.ControlsFor("gitlab").BranchMustBeProtected == nil {
		return total, 0, 0, 0
	}
	cfg := pc.ControlsFor("gitlab").BranchMustBeProtected
	defaultBranch := result.DefaultBranch
	patterns := cfg.NamePatterns
	defaultProtected := cfg.DefaultMustBeProtected != nil && *cfg.DefaultMustBeProtected
	// Branch protections in GitLab are patterns themselves (e.g.
	// "main", "release/*"); a branch is "protected" iff at least one
	// declared protection pattern matches its name.
	protectionPatterns := make([]string, 0, len(result.ProtectionData.BranchProtections))
	for _, p := range result.ProtectionData.BranchProtections {
		protectionPatterns = append(protectionPatterns, p.ProtectionPattern)
	}
	for _, name := range branches {
		matches := false
		if defaultProtected && name == defaultBranch {
			matches = true
		}
		if !matches && _matchesAnyGlob(name, patterns) {
			matches = true
		}
		if matches {
			toProtect++
			if _matchesAnyGlob(name, protectionPatterns) {
				protected++
			} else {
				unprotected++
			}
		}
	}
	return total, toProtect, protected, unprotected
}

// _readMapKey reads `key` from a value that may be either a
// map[string]any or a map[interface{}]any. Returns nil otherwise.
func _readMapKey(raw any, key string) any {
	switch m := raw.(type) {
	case map[string]interface{}:
		return m[key]
	case map[interface{}]interface{}:
		return m[key]
	}
	return nil
}

// _countDinDServices counts jobs that wire a Docker-in-Docker
// service (an entry under `services:` whose image string contains
// "dind"). Walks the merged conf so we see services declared in
// imported templates, not just the main job images. Mirrors the
// legacy "DinD Services Found" stat.
func _countDinDServices(result *control.AnalysisResult) int {
	if result == nil || result.PipelineImageData == nil || result.PipelineImageData.MergedConf == nil {
		return 0
	}
	count := 0
	for name, raw := range result.PipelineImageData.MergedConf.GitlabJobs {
		if gitlab.IsHiddenJob(name) {
			continue
		}
		v := _readMapKey(raw, "services")
		switch s := v.(type) {
		case []interface{}:
			for _, item := range s {
				if _serviceLooksLikeDind(item) {
					count++
					break
				}
			}
		case string:
			if strings.Contains(s, "dind") {
				count++
			}
		}
	}
	return count
}

// _serviceLooksLikeDind decodes a single services list entry — which
// may be a bare image string or a {name, alias, ...} map — and
// reports whether it references a Docker-in-Docker daemon image.
func _serviceLooksLikeDind(item interface{}) bool {
	switch v := item.(type) {
	case string:
		return strings.Contains(v, "dind")
	case map[string]interface{}:
		if name, ok := v["name"].(string); ok {
			return strings.Contains(name, "dind")
		}
	case map[interface{}]interface{}:
		if name, ok := v["name"].(string); ok {
			return strings.Contains(name, "dind")
		}
	}
	return false
}

// requirementGroupStats renders the two stat lines shared by the
// required-components and required-templates controls: how many AND-groups
// were configured and how many of them the pipeline satisfies for the given
// origin kind ("component" or "template").
func requirementGroupStats(resolved [][]string, result *control.AnalysisResult, kind string) []statLine {
	satisfied := countSatisfiedGroups(resolved, result, kind)
	return []statLine{
		{Label: statRequirementGroups, Value: fmt.Sprintf("%d", len(resolved))},
		{Label: statSatisfiedGroups, Value: fmt.Sprintf("%d", satisfied)},
	}
}

// countSatisfiedGroups returns how many DNF requirement groups have
// every required component (or template) actually present in the
// pipeline. Mirrors the rego matching rules in component_missing /
// template_missing: an origin matches when its cleaned location, the
// raw location, or any Plumber-augmented path equals the required
// entry. The kindFilter is "component" for ISSUE-408 and "template"
// for ISSUE-405 (anything that is not "component" or "hardcoded").
func countSatisfiedGroups(groups [][]string, result *control.AnalysisResult, kindFilter string) int {
	if result == nil || result.PipelineOriginData == nil || len(groups) == 0 {
		return 0
	}
	satisfied := 0
	for _, group := range groups {
		if len(group) == 0 {
			continue
		}
		all := true
		for _, required := range group {
			if !originGroupMatch(required, result.PipelineOriginData, kindFilter) {
				all = false
				break
			}
		}
		if all {
			satisfied++
		}
	}
	return satisfied
}

// countSatisfiedRequiredActionGroups is the GitHub equivalent of
// countSatisfiedGroups: each AND group is satisfied when every
// required `owner/repo[/path]` entry is referenced by at least one
// step-level `uses:` or job-level reusable-workflow `uses:` in the
// pipeline IR. Matching is ref-agnostic with a slash guard so
// `org/repo` matches `org/repo@v1` and `org/repo/sub@v1`, but not
// `org/repo-other@v1`.
func countSatisfiedRequiredActionGroups(groups [][]string, result *control.AnalysisResult) int {
	if result == nil || result.GitHubPipeline == nil || len(groups) == 0 {
		return 0
	}
	satisfied := 0
	for _, group := range groups {
		if len(group) == 0 {
			continue
		}
		all := true
		for _, required := range group {
			if !requiredActionReferenced(required, result.GitHubPipeline) {
				all = false
				break
			}
		}
		if all {
			satisfied++
		}
	}
	return satisfied
}

func requiredActionReferenced(required string, pipeline *ir.NormalizedPipeline) bool {
	if pipeline == nil || required == "" {
		return false
	}
	for i := range pipeline.Jobs {
		job := &pipeline.Jobs[i]
		if job.ReusableWorkflowUses != "" && actionRefMatches(job.ReusableWorkflowUses, required) {
			return true
		}
		for k := range job.Uses {
			if actionRefMatches(job.Uses[k].Uses, required) {
				return true
			}
		}
	}
	return false
}

// actionRefMatches mirrors _ref_matches in policies/required_actions.rego: owner
// and repository compare without case (ir.ActionName), the path after them
// keeps its case, and a required name with its own @ref never matches.
func actionRefMatches(reference, required string) bool {
	if reference == "" || required == "" || strings.Contains(required, "@") {
		return false
	}
	name, want := ir.ActionName(reference), ir.ActionName(required)
	return name == want || strings.HasPrefix(name, want+"/")
}

func originGroupMatch(required string, data *gitlab.GitlabPipelineOriginData, kindFilter string) bool {
	cleanRequired := utils.CleanOriginPath(required)
	for i := range data.Origins {
		o := &data.Origins[i]
		if !originKindMatches(o.OriginType, kindFilter) {
			continue
		}
		loc := o.GitlabIncludeOrigin.Location
		if loc == required || utils.CleanOriginPath(loc) == cleanRequired {
			return true
		}
		if o.PlumberOrigin.Path != "" && o.PlumberOrigin.Path == required {
			return true
		}
	}
	return false
}

func originKindMatches(originType, kindFilter string) bool {
	switch kindFilter {
	case "component":
		return originType == "component"
	case "template":
		return originType != "component" && originType != "hardcoded" && originType != ""
	default:
		return false
	}
}

// pathTierTag renders an attack path's tier as the same filled severity
// badge the Issues Found listing uses for a code's registered severity
// (renderSeverityBadge, cmd/analyze_gitlab.go): PathTier and IssueSeverity
// share their string values ("critical"|"high"|"medium"|"low"), so the
// tier reads straight through without a second color scheme.
func pathTierTag(t control.PathTier) string {
	switch t {
	case control.TierCritical:
		return renderSeverityBadge(control.SeverityCritical, " CRIT ")
	case control.TierHigh:
		return renderSeverityBadge(control.SeverityHigh, " HIGH ")
	case control.TierMedium:
		return renderSeverityBadge(control.SeverityMedium, " MED  ")
	default:
		return renderSeverityBadge(control.SeverityLow, " LOW  ")
	}
}

// packageManagersStatLines is the stats block of
// mise-en-place, the same on both providers.
func packageManagersStatLines(configs, tools, issues int) []statLine {
	return []statLine{
		{Label: "mise Configs Checked", Value: fmt.Sprintf("%d", configs)},
		{Label: "mise Tools Checked", Value: fmt.Sprintf("%d", tools)},
		{Label: "Issues Found", Value: fmt.Sprintf("%d", issues)},
	}
}

// runnerRuleStats renders jobsMustRunOnAuthorizedRunners' stat lines: the
// runners refused (ISSUE-511) and the ones an expression decides (ISSUE-512).
func runnerRuleStats(findings []opaengine.Finding) []statLine {
	unauthorized, unknowable := 0, 0
	for _, f := range findings {
		switch f.Code {
		case string(control.CodeRunnerUnauthorized):
			unauthorized++
		case string(control.CodeRunnerUnknowable):
			unknowable++
		}
	}
	return []statLine{
		{Label: "Unauthorized Runners", Value: fmt.Sprintf("%d", unauthorized)},
		{Label: "Runners Decided At Run Time", Value: fmt.Sprintf("%d", unknowable)},
	}
}
