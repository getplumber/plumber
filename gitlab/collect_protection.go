package gitlab

import (
	"net/http"

	"github.com/getplumber/plumber/configuration"
	"github.com/sirupsen/logrus"
	glab "gitlab.com/gitlab-org/api/client-go"
)

// isPremiumFeatureUnavailable reports whether an approval-rules/settings fetch
// failed with a 403/404 — the "feature unavailable / token lacks scope" signal
// that leaves the listing not-evaluable (never a false pass). It reads the
// typed HTTP status the fetch surfaces, not a substring of the error string,
// which embeds the request URL and could carry "403"/"404" spuriously (e.g. a
// project id), so a hard 500 on such a project is not misread as premium-missing.
func isPremiumFeatureUnavailable(status int) bool {
	return status == http.StatusForbidden || status == http.StatusNotFound
}

const (
	DataCollectionTypeGitlabProtectionVersion = "0.2.0"
)

// Behavior when commit is added constants
const (
	BehaviorWhenCommitIsAddedKeepApprovalsID = iota + 1
	BehaviorWhenCommitIsAddedRemoveCodeOwnerApprovalsID
	BehaviorWhenCommitIsAddedRemoveApprovalsID
)

// Behavior when commit is added text values
const (
	BehaviorWhenCommitIsAddedKeepApprovalsText   = "Keep approvals"
	BehaviorWhenCommitIsAddedRemoveCodeOwnerText = "Remove approvals by Code Owners if their files changed"
	BehaviorWhenCommitIsAddedRemoveApprovalsText = "Remove all approvals"
)

// GitLab squash option constants
const (
	SquashOptionNever      = "never"       // Never squash
	SquashOptionAlways     = "always"      // Always squash
	SquashOptionDefaultOn  = "default_on"  // Squash by default (can be turned off)
	SquashOptionDefaultOff = "default_off" // Don't squash by default (can be turned on)
)

// GitlabProtectionDataCollection handles protection data collection
type GitlabProtectionDataCollection struct{}

// GitlabProtectionData holds the collected protection data
type GitlabProtectionData struct {
	Branches []*GitlabProtectionDataBranch `json:"branches"`
}

// GitlabProtectionMetrics holds metrics about protection data
type GitlabProtectionMetrics struct {
	Branches int `json:"branches"`
}

// GitlabProtectionDataBranch holds branch information
type GitlabProtectionDataBranch struct {
	BranchName string `json:"branchName"`
	Default    bool   `json:"default"`
}

// GitlabProtectionAnalysisData holds all the data needed by protection controls
type GitlabProtectionAnalysisData struct {
	Branches          []string           `json:"branches"`
	BranchProtections []BranchProtection `json:"branchProtections"`
	// BranchProtectionsKnown records whether the protection listing was read
	// authoritatively. False on a 403 or any other failure, so the branch
	// controls report not-evaluable rather than reading an unreadable
	// listing as "this project protects nothing" - which is the precise
	// violation they exist to catch, and so the most damaging thing to
	// fabricate.
	//
	// The branch NAMES survive a protection failure, so the two facts are
	// tracked separately: the run still knows which branches exist.
	BranchProtectionsKnown bool                        `json:"branchProtectionsKnown"`
	MRApprovalRules        []*glab.ProjectApprovalRule `json:"mrApprovalRules"`
	// MRApprovalRulesKnown records whether the approval-rules listing was
	// read authoritatively. It stays false on a 403/404 (non-premium
	// GitLab, or a token without scope), so the approval-rule controls
	// (ISSUE-502/504) report not-evaluable rather than a false pass: an
	// unreadable listing must not make a project look compliant.
	MRApprovalRulesKnown bool                   `json:"mrApprovalRulesKnown"`
	MRApprovalSettings   *glab.ProjectApprovals `json:"mrApprovalSettings"`
	MRSettings           *glab.Project          `json:"mrSettings"`
	// PipelinesMustSucceedKnown and AllThreadsMustBeResolvedKnown say whether
	// the platform snapshot carried each of the two merge gates of 2026-12-02.
	// A gate that is not known holds an unread false in MRSettings: it is left
	// out of the comparison, and a policy that expects it can never pass on
	// it (see control.markMergeGatesGap). Each gate is tracked on its own.
	// Always true on a live collection.
	PipelinesMustSucceedKnown     bool `json:"pipelinesMustSucceedKnown"`
	AllThreadsMustBeResolvedKnown bool `json:"allThreadsMustBeResolvedKnown"`
}

// Run fetches all GitLab protection data needed by the controls
func (dc *GitlabProtectionDataCollection) Run(
	project *ProjectInfo,
	token string,
	conf *configuration.Configuration,
) (*GitlabProtectionAnalysisData, *GitlabProtectionMetrics, error) {

	l := l.WithFields(logrus.Fields{
		"dataCollection":        "GitlabProtection",
		"dataCollectionVersion": DataCollectionTypeGitlabProtectionVersion,
		"project":               project.Path,
	})
	l.Info("Start data collection")

	returnedData := &GitlabProtectionAnalysisData{}
	metrics := &GitlabProtectionMetrics{}

	// Get project branches and branch protections together.
	//
	// A protection failure is NOT fatal to this collection. It costs the two
	// branch controls their verdict and nothing else - the approval rules
	// and settings below are separate endpoints, and aborting here would
	// take three more controls down with it for a permission this project
	// may simply not grant.
	//
	// A failure with no branches at all IS fatal: with no branch list there
	// is nothing to report on either way.
	branches, branchProtections, err := FetchProjectBranchData(project.Path, token, conf.GitlabURL, conf)
	switch {
	case err != nil && len(branches) == 0:
		l.WithError(err).Error("Failed to fetch project branch data")
		return nil, metrics, err
	case err != nil:
		l.WithError(err).Warn("Branch protections unreadable; the branch controls will report not-evaluable")
		returnedData.Branches = branches
		returnedData.BranchProtectionsKnown = false
	default:
		returnedData.Branches = branches
		returnedData.BranchProtections = branchProtections
		returnedData.BranchProtectionsKnown = true
	}
	metrics.Branches = len(branches)

	// Get project MR approval rules (may 403/404 when the token cannot read them; GitLab Free returns 200 with an empty list)
	approvalRules, rulesStatus, err := FetchProjectMRApprovalRules(project.ID, token, conf.GitlabURL, conf)
	if err != nil {
		if !isPremiumFeatureUnavailable(rulesStatus) {
			l.WithError(err).Error("Failed to fetch MR approval rules")
			return nil, metrics, err
		}
		l.WithError(err).Warn("MR approval rules not available (may require premium)")
		// If 403/404 error, MRApprovalRules stays nil and MRApprovalRulesKnown
		// stays false, so ISSUE-502/504 report not-evaluable, not a false pass.
	} else {
		returnedData.MRApprovalRules = approvalRules
		returnedData.MRApprovalRulesKnown = true
	}

	// Get project MR approval settings (may 403/404 when the token cannot read them; GitLab Free returns 200 with an empty list)
	approvalSettings, settingsStatus, err := FetchProjectMRApprovalSettings(project.ID, token, conf.GitlabURL, conf)
	if err != nil {
		if !isPremiumFeatureUnavailable(settingsStatus) {
			l.WithError(err).Error("Failed to fetch MR approval settings")
			return nil, metrics, err
		}
		l.WithError(err).Warn("MR approval settings not available (may require premium)")
		// If 403/404 error, MRApprovalSettings stays nil, so ISSUE-503 reports
		// not-evaluable, not a false pass (the nil pointer is the Known signal).
	} else {
		returnedData.MRApprovalSettings = approvalSettings
	}

	// Get project settings (includes MR settings like squash, merge method)
	projectSettings, _, err := FetchGitlabProject(project.ID, token, conf.GitlabURL, conf)
	if err != nil {
		l.WithError(err).Error("Failed to fetch project settings")
		return nil, metrics, err
	}
	returnedData.MRSettings = projectSettings
	returnedData.PipelinesMustSucceedKnown = true
	returnedData.AllThreadsMustBeResolvedKnown = true

	// The project's member list used to be collected here. Nothing read it:
	// no control, no IR field, no report. It cost one privileged request
	// per run (GET /projects/:id/members/all), which a CI job token cannot
	// make, so it was also one of the reasons a run needed a personal token
	// at all. Collecting data no rule consumes is not free (#368).

	l.WithFields(logrus.Fields{
		"branchCount":           len(returnedData.Branches),
		"branchProtectionCount": len(returnedData.BranchProtections),
	}).Info("Protection data collection completed")

	return returnedData, metrics, nil
}
