package provider

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	glabCI "github.com/getplumber/plumber/gitlab"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/pbom"
	"github.com/spf13/cobra"
)

func init() {
	Register(&GitLabProvider{})
}

// GitLabProvider implements Provider for GitLab CI/CD.
type GitLabProvider struct{}

func (p *GitLabProvider) Name() string { return "gitlab" }

func (p *GitLabProvider) Controls(pc *configuration.PlumberConfig) []control.ControlEntry {
	return control.RunControls(pc, configuration.ProviderGitLab)
}

func (p *GitLabProvider) ComputeCompliance(result *control.AnalysisResult, conf *configuration.Configuration) (float64, int) {
	// --no-controls wins over the config: the controls enabled in
	// .plumber.yaml are ignored, so nothing is evaluated and nothing is
	// counted. The zero is what makes the gate a no-op.
	if conf.NoControls {
		return 0.0, 0
	}
	if result.CiMissing || !result.CiValid {
		return 0.0, 0
	}
	findingCountsByControl := map[string]int{}
	for _, f := range result.Findings {
		if info := control.LookupCode(control.ErrorCode(f.Code)); info != nil {
			findingCountsByControl[info.ControlName]++
		}
	}
	passed := 0
	controlCount := 0
	entries := control.RunControls(conf.PlumberConfig, configuration.ProviderGitLab)
	control.MarkSkippedByFilter(entries, conf.ControlsFilter, conf.SkipControlsFilter)
	for _, e := range entries {
		if e.Skipped {
			continue
		}
		// A control whose data lane supplied nothing is neither passed nor
		// failed, so it leaves the ratio entirely rather than counting as a
		// pass on an empty findings list. Counting it would report 100% on a
		// run that evaluated nothing — the exact false green the
		// not_evaluable status exists to prevent.
		//
		// Keyed on result.NotEvaluable, NOT on StatusFor: StatusFor also
		// returns StatusError for the older run-wide degradation signals,
		// and excluding those would change what a STANDALONE run reports.
		// (Those cases can still render as a pass, which is a real but
		// pre-existing gap, and not this change's to alter silently.)
		if _, unevaluated := result.NotEvaluable[e.ControlName]; unevaluated {
			continue
		}
		controlCount++
		if findingCountsByControl[e.ControlName] == 0 {
			passed++
		}
	}
	if controlCount == 0 {
		return 0.0, 0
	}
	return float64(passed) * 100.0 / float64(controlCount), controlCount
}

func (p *GitLabProvider) Run(conf *configuration.Configuration) (*control.AnalysisResult, error) {
	result, err := control.RunAnalysis(conf)
	if err != nil {
		return nil, fmt.Errorf("analysis failed: %w", err)
	}
	return result, nil
}

func (p *GitLabProvider) RunRemote(_ *configuration.Configuration) (*control.AnalysisResult, error) {
	return nil, ErrNoRemote
}

// imageComplianceFor is pbom.ImageComplianceFor with this path's conf read
// for it. conf is required, as everywhere else on this path (the writers read
// conf.GitlabURL unconditionally).
func imageComplianceFor(result *control.AnalysisResult, conf *configuration.Configuration, platform *pbom.PlatformSummary) *pbom.ImageComplianceData {
	return pbom.ImageComplianceFor(result, conf.NoControls, platform)
}

// pipelineJobsOf returns the analyzed pipeline's jobs, which the PBOM reads
// for each job's service images and runner tags. Nil when the run produced no
// normalized pipeline (a missing or invalid CI configuration), so the
// document leaves the jobs key out rather than claiming an empty pipeline.
func pipelineJobsOf(result *control.AnalysisResult) []ir.Job {
	if result == nil || result.Pipeline == nil {
		return nil
	}
	return result.Pipeline.Jobs
}

func (p *GitLabProvider) WritePBOM(result *control.AnalysisResult, conf *configuration.Configuration, filePath string, score *control.PlumberScoreResult, scoreMode bool, platform *pbom.PlatformSummary) error {
	complianceData := imageComplianceFor(result, conf, platform)
	overrideData := pbom.BuildIncludeOverrideData(result)
	gen := pbom.NewGenerator(result.ProjectPath, result.ProjectID, conf.GitlabURL, conf.Branch).
		WithComplianceData(complianceData).
		WithIncludeOverrideData(overrideData).
		WithJobResources(pipelineJobsOf(result)).
		WithCapabilities(CapabilitiesOf(result, conf)).
		WithCommit(result.ArtifactCommitSHA, result.ArtifactRef)
	if conf.NoControls {
		gen = gen.WithoutComplianceVerdicts()
	}
	bom := gen.Generate(result.PipelineImageData, result.PipelineOriginData)
	bom.PlumberScore = pbom.BuildPlumberScoreSummary(score, scoreMode)
	bom.ApplyPlatformSummary(platform)

	f, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("failed to create PBOM file: %w", err)
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func (p *GitLabProvider) WritePBOMCycloneDX(result *control.AnalysisResult, conf *configuration.Configuration, filePath string, score *control.PlumberScoreResult, scoreMode bool, platform *pbom.PlatformSummary) error {
	complianceData := imageComplianceFor(result, conf, platform)
	overrideData := pbom.BuildIncludeOverrideData(result)
	gen := pbom.NewGenerator(result.ProjectPath, result.ProjectID, conf.GitlabURL, conf.Branch).
		WithComplianceData(complianceData).
		WithIncludeOverrideData(overrideData).
		WithJobResources(pipelineJobsOf(result)).
		WithCommit(result.ArtifactCommitSHA, result.ArtifactRef)
	if conf.NoControls {
		gen = gen.WithoutComplianceVerdicts()
	}
	bom := gen.Generate(result.PipelineImageData, result.PipelineOriginData)
	bom.PlumberScore = pbom.BuildPlumberScoreSummary(score, scoreMode)
	bom.ApplyPlatformSummary(platform)
	cdx := bom.ToCycloneDX("")

	f, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("failed to create CycloneDX PBOM file: %w", err)
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(cdx)
}

func (p *GitLabProvider) PostAnalysisActions(cmd *cobra.Command, result *control.AnalysisResult, conf *configuration.Configuration, s PostActionSummary) error {
	if mrComment, _ := cmd.Flags().GetBool("mr-comment"); mrComment {
		if result.DataCollectionDegraded {
			// A transient collection failure must not overwrite the MR comment
			// with a partial result whose score reads as a clean A on an empty
			// pipeline (#220).
			fmt.Fprintf(os.Stderr, "Skipping merge request comment: data collection was incomplete; not overwriting with a partial result.\n")
		} else if mrIID := glabCI.DetectMergeRequestIID(); mrIID != 0 {
			fmt.Fprintf(os.Stderr, "Merge request pipeline detected (MR !%d), posting Plumber comment...\n", mrIID)
			if err := control.ManageMergeRequestComment(result.ProjectID, mrIID, result, conf.PlumberConfig, s.Passed, s.GateLine, conf, s.Score, s.ScoreMode, s.ScorePoint, s.Platform); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to post merge request comment: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "Merge request comment posted successfully\n")
			}
		}
	}
	if badge, _ := cmd.Flags().GetBool("badge"); badge {
		shouldUpdate, skipReason := gitLabBadgeShouldUpdate(cmd, result, conf)
		if !shouldUpdate {
			fmt.Fprintf(os.Stderr, "Skipping badge update (%s)\n", skipReason)
		} else {
			fmt.Fprintf(os.Stderr, "Updating project badge...\n")
			// In platform mode the letter is the platform's global one, and
			// there is no local score to fall back on when it is missing:
			// the badge is then left on its last good value (spec s5).
			update := func() error { return control.ManageProjectBadge(result.ProjectID, conf, s.Score) }
			if s.Platform != nil {
				update = func() error { return control.ManageProjectBadgePlatform(result.ProjectID, conf, s.Platform) }
			}
			if err := update(); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: failed to update project badge: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "Project badge updated successfully\n")
			}
		}
	}
	return nil
}

func (p *GitLabProvider) BlobURLInfix() string { return "/-/blob/" }

func (p *GitLabProvider) CIEnvVars() CIEnvMapping {
	return CIEnvMapping{
		ServerURL: "CI_SERVER_URL",
		RepoPath:  "CI_PROJECT_PATH",
		CommitSHA: "CI_COMMIT_SHA",
		RefName:   "CI_COMMIT_REF_NAME",
		// Set by GitLab only on merged results pipelines and merge trains,
		// where CI_COMMIT_SHA is the ephemeral merge commit.
		MergeRequestSourceSHA: "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA",
		// Set on every merge request pipeline; differs from CI_PROJECT_PATH
		// when the merge request comes from a fork.
		MergeRequestSourceProjectPath: "CI_MERGE_REQUEST_SOURCE_PROJECT_PATH",
	}
}

func gitLabBadgeShouldUpdate(cmd *cobra.Command, result *control.AnalysisResult, conf *configuration.Configuration) (bool, string) {
	// A network/rate-limit blip should leave the last good badge untouched, not
	// replace it with a misleading score from an empty pipeline (#220).
	if result.DataCollectionDegraded {
		return false, "data collection was incomplete; badge left unchanged to avoid overwriting the last good score"
	}
	if glabCI.IsRunningInCI() {
		if glabCI.IsOnDefaultBranchCI() {
			return true, ""
		}
		return false, "not on default branch in CI"
	}
	if result.CIConfigSource == "local" {
		return false, "using local CI files (testing mode)"
	}
	if !cmd.Flags().Changed("branch") {
		return true, ""
	}
	if conf.Branch == result.DefaultBranch {
		return true, ""
	}
	return false, fmt.Sprintf("analyzing branch '%s', not default branch '%s'", conf.Branch, result.DefaultBranch)
}
