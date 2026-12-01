package control

import (
	"slices"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/packagemanager/mise"
)

// controlPackageManagersMustBeCompliant checks the package manager files
// of the repository (#254). Only mise is supported.
const controlPackageManagersMustBeCompliant = "packageManagersMustBeCompliant"

// PackageManagerControls lists the controls that do not depend on the
// provider: they are configured by a top-level key of .plumber.yaml
// (`mise:`), not under gitlab.controls or github.controls. A missing or
// disabled mise block skips the control.
func PackageManagerControls(pc *configuration.PlumberConfig) []ControlEntry {
	if pc == nil {
		return nil
	}
	return []ControlEntry{{
		DisplayName: "Package managers must be compliant",
		ControlName: controlPackageManagersMustBeCompliant,
		Skipped:     !pc.Mise.IsEnabled(),
	}}
}

// RunControls lists every control a run on provider evaluates: the
// provider's own controls (GitLabControls, GitHubControls), then the
// provider-independent ones (PackageManagerControls). The report, the
// score and the MR comment read this list.
func RunControls(pc *configuration.PlumberConfig, provider string) []ControlEntry {
	var entries []ControlEntry
	switch provider {
	case configuration.ProviderGitLab:
		entries = GitLabControls(pc)
	case configuration.ProviderGitHub:
		entries = GitHubControls(pc)
	default:
		return nil
	}
	return append(entries, PackageManagerControls(pc)...)
}

// miseChecksRun reports whether at least one mise check runs: the
// top-level mise block is present, not disabled, and turns a check on.
func miseChecksRun(pc *configuration.PlumberConfig) bool {
	return pc != nil && pc.Mise.IsEnabled() && pc.Mise.AnyCheckEnabled()
}

// scanPackageManagers reads the package manager files of the local
// checkout at root into pipeline. Nothing is read when no mise check runs.
// An empty root means there is no checkout: pipeline.Mise stays nil and
// markPackageManagersGap reports the control not evaluated. Reading files
// from disk works the same for every provider; remote reading comes after
// (#254).
func scanPackageManagers(pipeline *ir.NormalizedPipeline, root string, pc *configuration.PlumberConfig) {
	if pipeline == nil || root == "" || !miseChecksRun(pc) {
		return
	}
	pipeline.Mise = mise.Scan(root)
}

// markPackageManagersGap reports packageManagersMustBeCompliant not
// evaluated, never passed, when it could not check anything:
//   - the mise block is on but turns no check on (config_required),
//   - there is no local checkout (a remote run).
//
// A mise file that exists but cannot be read or parsed is not a gap: it
// fails closed with ISSUE-1009, and the readable configs keep their
// findings. A missing or disabled mise block leaves the result alone: the
// control is skipped.
func markPackageManagersGap(r *AnalysisResult, pc *configuration.PlumberConfig) {
	if pc == nil || !pc.Mise.IsEnabled() {
		return
	}
	m := r.evaluatedPipeline().MiseOrNil()
	switch {
	case !pc.Mise.AnyCheckEnabled():
		r.MarkNotEvaluable(controlPackageManagersMustBeCompliant, ReasonConfigRequired)
	case m == nil:
		r.MarkNotEvaluable(controlPackageManagersMustBeCompliant, ReasonLaneNotCollected)
	default:
		return
	}
	r.DropNotEvaluableFindings()
}

// skipFilterWithMise returns skip plus packageManagersMustBeCompliant when
// the top-level mise block is missing or disabled. DisabledControlNames
// only reads the provider controls, which do not carry the mise switch, so
// this is how the finding filter and the failed-policy count learn that
// the control is off.
func skipFilterWithMise(skip []string, pc *configuration.PlumberConfig) []string {
	if pc != nil && pc.Mise.IsEnabled() {
		return skip
	}
	return append(slices.Clone(skip), controlPackageManagersMustBeCompliant)
}

// engineConfigFor is the Rego config of one provider's run: the provider's
// controls (buildEngineConfig) plus the top-level mise block, which does
// not depend on the provider.
func engineConfigFor(pc *configuration.PlumberConfig, controls *configuration.ControlsConfig, gitlabURL string) map[string]any {
	cfg := buildEngineConfig(controls, gitlabURL)
	if pc == nil {
		return cfg
	}
	if pm := packageManagersEngineConfig(pc.Mise); pm != nil {
		if cfg == nil {
			cfg = map[string]any{}
		}
		cfg[controlPackageManagersMustBeCompliant] = pm
	}
	return cfg
}

// packageManagersEngineConfig projects the top-level mise block onto the
// Rego input (input.config.packageManagersMustBeCompliant.mise). A check
// whose block is absent or disabled is left out, so its rules abstain.
func packageManagersEngineConfig(m *configuration.MiseConfig) map[string]any {
	if !m.IsEnabled() {
		return nil
	}
	miseCfg := map[string]any{
		"exemptPackages": stringsOrEmpty(m.ExemptPackages),
		"exemptPaths":    stringsOrEmpty(m.ExemptPaths),
	}
	if m.LockfileCheckEnabled() {
		lf := m.Lockfile
		lockfile := map[string]any{
			"requireChecksums":  lf.RequireChecksums == nil || *lf.RequireChecksums,
			"requireProvenance": stringsOrEmpty(lf.RequireProvenance),
			"requiredPlatforms": stringsOrEmpty(lf.RequiredPlatforms),
		}
		if lf.MinimumLockfileVersion != nil {
			lockfile["minimumLockfileVersion"] = *lf.MinimumLockfileVersion
		}
		miseCfg["lockfile"] = lockfile
	}
	return map[string]any{"mise": miseCfg}
}

func stringsOrEmpty(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// MiseTotals returns how many mise configs the scan read and how many tool
// requests they declare, for the stats blocks.
func MiseTotals(m *ir.MiseScan) (configs, tools int) {
	if m == nil {
		return 0, 0
	}
	for _, c := range m.Configs {
		tools += len(c.Tools)
	}
	return len(m.Configs), tools
}
