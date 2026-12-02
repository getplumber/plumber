package control

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/packagemanager/mise"
	"github.com/getplumber/plumber/utils"
)

// controlMiseEnPlace checks the mise files of the repository (#254):
// configs, lockfiles and .tool-versions.
const controlMiseEnPlace = "mise-en-place"

// PackageManagerControls lists the controls that do not depend on the
// provider: they are configured by a top-level key of .plumber.yaml
// (`mise:`), not under gitlab.controls or github.controls. A missing or
// disabled mise block skips the control.
func PackageManagerControls(pc *configuration.PlumberConfig) []ControlEntry {
	if pc == nil {
		return nil
	}
	return []ControlEntry{{
		DisplayName: "mise-en-place",
		ControlName: controlMiseEnPlace,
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
// checkout (conf.GitRepoRoot) into pipeline. It reads them when any
// configuration the run collects for turns a mise check on: the run's own
// configuration, or in platform mode every resolved policy
// (collectionConfigs), since each policy is then evaluated over this one
// scan. Nothing is read when --controls / --skip-controls leave
// mise-en-place out: a control the run does not report must not stop it.
// An empty root means there is no checkout: pipeline.Mise stays nil and
// markPackageManagersGap reports the control not evaluated. Reading files
// from disk works the same for every provider; remote reading comes after
// (#254).
//
// A mise file that cannot be read stops the run: the error
// (*mise.ReadError) lists every such file, and no report is produced. A
// file under exemptPaths only spares the run when every configuration
// that checks mise exempts it.
func scanPackageManagers(pipeline *ir.NormalizedPipeline, conf *configuration.Configuration) error {
	if pipeline == nil || conf == nil || conf.GitRepoRoot == "" {
		return nil
	}
	if !shouldRunControl(controlMiseEnPlace, conf) {
		return nil
	}
	var opts mise.Options
	for _, pc := range collectionConfigs(conf) {
		if !miseChecksRun(pc) {
			continue
		}
		opts.ExemptPaths = append(opts.ExemptPaths, stringsOrEmpty(pc.Mise.ExemptPaths))
		// .tool-versions is read for the lockfile check only (ISSUE-1009).
		// The sources check reads lock entries: a shorthand's backend and
		// the locked download URLs.
		opts.ToolVersions = opts.ToolVersions || pc.Mise.LockfileCheckEnabled()
		opts.Lockfiles = opts.Lockfiles || pc.Mise.LockfileCheckEnabled() || pc.Mise.SourcesCheckEnabled()
		opts.Tasks = opts.Tasks || pc.Mise.TasksCheckEnabled()
	}
	if len(opts.ExemptPaths) == 0 {
		return nil
	}
	root := conf.GitRepoRoot
	opts.Tracked = func(paths []string) []string { return trackedFiles(root, paths) }
	scan, err := mise.Scan(root, opts)
	if err != nil {
		return err
	}
	pipeline.Mise = scan
	return nil
}

// trackedFiles keeps the paths git tracks in the repository at root: a
// mise local config on disk is personal unless it was committed. When git
// cannot answer, every path is kept, so a committed file is never missed.
func trackedFiles(root string, paths []string) []string {
	if len(paths) == 0 {
		return paths
	}
	out, err := utils.GitOutput(root, append([]string{"ls-files", "-z", "--"}, paths...)...)
	if err != nil {
		return paths
	}
	tracked := map[string]bool{}
	for _, p := range strings.Split(out, "\x00") {
		tracked[p] = true
	}
	var kept []string
	for _, p := range paths {
		if tracked[p] {
			kept = append(kept, p)
		}
	}
	return kept
}

// markPackageManagersGap reports mise-en-place not
// evaluated, never passed, when it could not check anything:
//   - the mise block is on but turns no check on (config_required),
//   - there is no local checkout (a remote run).
//
// A mise file that cannot be read is not a gap: it stops the run before
// this point (scanPackageManagers). A missing or disabled mise block
// leaves the result alone: the control is skipped.
func markPackageManagersGap(r *AnalysisResult, pc *configuration.PlumberConfig) {
	if pc == nil || !pc.Mise.IsEnabled() {
		return
	}
	m := r.evaluatedPipeline().MiseOrNil()
	switch {
	case !pc.Mise.AnyCheckEnabled():
		r.MarkNotEvaluable(controlMiseEnPlace, ReasonConfigRequired)
	case m == nil:
		r.MarkNotEvaluable(controlMiseEnPlace, ReasonLaneNotCollected)
	default:
		return
	}
	r.DropNotEvaluableFindings()
}

// skipFilterWithMise returns skip plus mise-en-place when
// the top-level mise block is missing or disabled. DisabledControlNames
// only reads the provider controls, which do not carry the mise switch, so
// this is how the finding filter and the failed-policy count learn that
// the control is off.
func skipFilterWithMise(skip []string, pc *configuration.PlumberConfig) []string {
	if pc != nil && pc.Mise.IsEnabled() {
		return skip
	}
	return append(slices.Clone(skip), controlMiseEnPlace)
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
		cfg[controlMiseEnPlace] = pm
	}
	return cfg
}

// packageManagersEngineConfig projects the top-level mise block onto the
// Rego input (input.config["mise-en-place"].mise). A check
// whose block is absent or disabled is left out, so its rules abstain.
func packageManagersEngineConfig(m *configuration.MiseConfig) map[string]any {
	if !m.IsEnabled() {
		return nil
	}
	miseCfg := map[string]any{
		"required":       m.Required,
		"exemptPackages": stringsOrEmpty(m.ExemptPackages),
		"exemptPaths":    stringsOrEmpty(m.ExemptPaths),
	}
	if m.LockfileCheckEnabled() {
		lf := m.Lockfile
		lockfile := map[string]any{
			"requireChecksums":  lf.RequireChecksums == nil || *lf.RequireChecksums,
			"requireProvenance": stringsOrEmpty(lf.RequireProvenance),
			"trustedProvenance": lf.TrustedProvenanceOrDefault(),
			"requiredPlatforms": stringsOrEmpty(lf.RequiredPlatforms),
		}
		if lf.MinimumLockfileVersion != nil {
			lockfile["minimumLockfileVersion"] = *lf.MinimumLockfileVersion
		}
		miseCfg["lockfile"] = lockfile
	}
	if m.VersionsCheckEnabled() {
		miseCfg["versions"] = map[string]any{
			"forbiddenVersions": stringsOrEmpty(m.Versions.ForbiddenVersions),
		}
	}
	if m.TasksCheckEnabled() {
		groups, _ := m.Tasks.ResolvedRequiredGroups() // validated at load
		miseCfg["tasks"] = map[string]any{"requiredGroups": toAnyGroups(groups)}
	}
	if m.SourcesCheckEnabled() {
		sources := map[string]any{
			"trustedTools":       stringsOrEmpty(m.Sources.TrustedTools),
			"trustedReplacement": stringsOrEmpty(m.Sources.TrustedReplacement),
			"trustedOptions":     stringsOrEmpty(m.Sources.TrustedOptions),
		}
		// Absent trustedRegistries: the locked URLs are not checked, so
		// the key is left out and ISSUE-1014 abstains.
		if registries, ok := m.Sources.TrustedRegistriesList(); ok {
			sources["trustedRegistries"] = registries
		}
		miseCfg["sources"] = sources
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
