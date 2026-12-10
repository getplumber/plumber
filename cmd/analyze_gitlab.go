package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	defaultconfig "github.com/getplumber/plumber/defaultConfig"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	plumberprovider "github.com/getplumber/plumber/provider"
	"github.com/getplumber/plumber/utils"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v2"
)

var (
	// Flags for analyze command
	gitlabURL     string
	githubURL     string
	providerFlag  string
	projectPath   string
	defaultBranch string
	outputFile    string
	printOutput   bool
	configFile    string
	// configExplicitlySet is true when --config (or PLUMBER_ANALYZE_CONFIG)
	// was supplied. It gates the zero-config fallback: a missing DEFAULT
	// config path falls back to the embedded default, but a missing
	// EXPLICITLY-requested path is a user error and still fails.
	configExplicitlySet bool
	threshold           float64
	// thresholdSet is true when the deprecated --threshold was supplied
	// explicitly (flag or PLUMBER_ANALYZE_THRESHOLD); it switches the gate
	// back to the legacy passing-controls percentage.
	thresholdSet bool
	minScore     string
	minPoints    float64
	// minPointsSet distinguishes an explicit --min-points from its default:
	// when only --min-score is given, the points gate is off.
	minPointsSet      bool
	pbomFile          string
	pbomCycloneDXFile string
	sarifFile         string
	glsastFile        string
	junitFile         string
	csvFile           string
	ocsfFile          string
	mrComment         bool
	badge             bool
	showScore         bool
	showScorePoint    bool
	pushScore         bool
	scoreEndpoint     string
	platformURL       string
	// platformAllowHTTP opts in to a plain-http --platform endpoint whose
	// host is not loopback (row 46). Without it such an endpoint is refused
	// before any credential is sent; https and loopback http are unaffected.
	platformAllowHTTP bool
	controlsFilter    string
	skipControls      string
	// noControls (--no-controls) turns off control evaluation for the run.
	// It overrides .plumber.yaml, for the case where the user wants an
	// artifact (typically the PBOM) and not a verdict. Nothing is
	// evaluated, so there is no score and no gate.
	//
	// It carries a PLUMBER_ANALYZE_NO_CONTROLS fallback like every other
	// analyze flag. Anyone able to set that variable can already neutralise
	// the gate through PLUMBER_ANALYZE_MIN_POINTS / _THRESHOLD, so the env
	// surface is a property of the whole flag set, not of this flag.
	noControls   bool
	ciConfigPath string
	// scoreProfile selects the scoring formula: "v4" (attack paths,
	// contextual severity, explanations; the default) or "v3" (the previous
	// per-code severities). Case-insensitive, trimmed; validated by
	// validateScoreProfile.
	scoreProfile string
)

// defaultScoreProfile is the --score-profile default: the contextual
// score (v4) in every mode; v3 selects the previous formula.
const defaultScoreProfile = "v4"

const (
	errConfigFileNotFound = "configuration file not found: %w. Create one with `plumber config generate` or `plumber config init`"
	fmtIndentLine         = "  %s\n"
	fmtIndentPara         = "  %s\n\n"
	fmtIndentColored      = "  %s%s%s\n"
	fmtColored            = "%s%s%s\n"
)

var analyzeCmd = &cobra.Command{
	Use:          "analyze [TARGET]",
	Short:        "Analyze the CI/CD configuration of a GitHub or GitLab repository",
	SilenceUsage: true, // Don't print usage on errors (e.g., threshold failures)
	// One optional positional: the repository to scan. Before it existed, extra
	// arguments were silently dropped and `plumber analyze <url>` scanned the
	// current directory's remote instead.
	Args: cobra.MaximumNArgs(1),
	Long: `Analyze the CI/CD configuration and report its security findings.

Without TARGET, the repository is the git remote of the current directory.
With TARGET, it is that repository, fetched through the provider API:
  github.com/owner/repo, https://github.com/owner/repo, owner/repo (github.com),
  gitlab.com/group/project, https://gitlab.example.com/group/sub/project,
  git@host:path.git. A /tree/<branch> suffix selects the branch; the other page
  suffixes a browser URL carries (/blob, /pull, /-/merge_requests) are ignored.
  Any host other than github.com and gitlab.com is GitLab unless --provider github.

GitHub (github.com remote, or a GitHub TARGET / --project):
  Inside a clone, scans the local .github/workflows and the repository settings.
  With a TARGET or --project, fetches the workflows through the GitHub API.
  Token: GH_TOKEN (GH_ENTERPRISE_TOKEN for a GitHub Enterprise Server host).

GitLab (gitlab.com or self-hosted remote, or a GitLab TARGET / --gitlab-url):
  Connects to GitLab, retrieves CI/CD configuration and project settings, and runs
  checks including pipeline origins, images, tags, and branch protection.
  Token: GITLAB_TOKEN, unless --platform is set: platform mode reads the
  configuration and project settings from the platform, so a CI job can run with
  no GitLab token at all.

Every run keeps its JSON report in the user cache directory, under
plumber/runs/<provider>/<owner>/<repo>.json (plumber/runs/local/<hash>.json
without a project), where plumber explain -a N reads an attack path back.

Flags (auto-detected from git remote if not specified; TARGET sets them for you):
  --gitlab-url    GitLab instance URL (auto-detected from git remote)
  --github-url    GitHub Enterprise Server API host (empty = api.github.com)
  --project       Full path of the project (auto-detected from git remote)
  --provider      Force github or gitlab when the host does not tell

Optional flags:
  --config           Path to .plumber.yaml config file (default: .plumber.yaml)
  --min-points       Minimum Plumber Score points to pass, 0-100 (default: 100 — any finding fails)
  --min-score        Minimum Plumber Score letter to pass, A-E (e.g. B fails on C, D, E)
  --threshold        Deprecated: minimum percentage of passing controls, 0-100; use --min-points / --min-score
  --branch           Branch to analyze (defaults to project's default branch)
  --print            Print the human-readable report and, on a terminal, the progress bar (default: true). Log verbosity is controlled by --verbose, file outputs by --output/--sarif/...
  --output           Write JSON results to file (optional)
  --junit            Write a JUnit XML report to file (for GitLab MR test summary widgets)
  --pbom             Write PBOM (Pipeline Bill of Materials) to file (optional)
  --pbom-cyclonedx   Write PBOM in CycloneDX format for integration with security tools
  --mr-comment       Post/update a Plumber comment on the merge request (requires api scope, merge request pipeline only)
  --badge            Create/update a Plumber letter-score badge on the project (requires api scope; only runs on default branch)
  --score            Letter score, points, bar, and counts in stdout (banner only); points + score in JSON/PBOM/CycloneDX; badge/MR use letter when set (optional)
  --score-point      Same as --score plus full points breakdown in stdout and MR comment (optional; wins if both set)
  --score-push       Publish this repo's Plumber Score to the hosted badge service (CI only; a local run is a no-op) (optional)
  --score-endpoint   Score service base URL (default https://score.getplumber.io); override only for a self-hosted score service (optional)
  --score-profile    Scoring formula: v4 (attack paths, default) or v3 (per-code severities)
  --controls         Run only listed controls (comma-separated)
  --skip-controls    Skip listed controls (comma-separated)
  --no-controls      Run no control at all: collect the pipeline, write the requested inventory
                     artifacts (PBOM, JSON, CSV, OCSF), skip evaluation, withhold the score, exit 0.
                     Every control reports as skipped, never passed. --sarif / --glsast are NOT
                     written (an empty security report clears existing alerts); --junit is
                     written with every control marked skipped. Overrides the controls enabled
                     in .plumber.yaml; cannot be combined with --controls /
                     --skip-controls
  --fail-warnings    Treat configuration warnings as errors (exit 2)
  --ci-config-path   Override the CI configuration file path (default: auto-detected from GitLab project settings, usually .gitlab-ci.yml)

Exit codes:
  0  Analysis passed (score gate met, or --no-controls with data collection intact)
  1  Gate failure (Plumber Score below --min-points / --min-score, or deprecated --threshold not met)
  2  Runtime error (configuration error, network failure, missing token, etc.)

Examples:
  # Set token via environment variable
  export GITLAB_TOKEN=glpat-xxxx

  # Analyze the current repo (provider, host and project from the git remote)
  plumber analyze

  # Analyze another repository, on GitHub or GitLab
  plumber analyze github.com/owner/repo
  plumber analyze https://gitlab.com/mygroup/myproject
  plumber analyze https://gitlab.example.com/mygroup/myproject/-/tree/release

  # The same with explicit flags
  plumber analyze --provider github --project owner/repo
  plumber analyze --gitlab-url https://gitlab.com --project mygroup/myproject

  # Analyze with custom config and a relaxed score gate
  plumber analyze gitlab.com/mygroup/myproject --config custom.yaml --min-points 80

  # Analyze and save JSON to file (no stdout)
  plumber analyze gitlab.com/mygroup/myproject --print=false --output results.json

  # Analyze a project that uses a custom CI configuration file path
  plumber analyze --ci-config-path my-custom-ci.yml

  # PBOM only: no control evaluated, no score, no gate (exit 0 unless collection fails)
  plumber analyze --pbom-cyclonedx pbom.cdx --no-controls --print=false
`,
	RunE: runAnalyze,
}

func init() {
	rootCmd.AddCommand(analyzeCmd)

	// GitLab connection flags (auto-detected from git remote if not specified)
	analyzeCmd.Flags().StringVar(&gitlabURL, "gitlab-url", "", "GitLab instance URL (auto-detected from git remote, required otherwise)")
	analyzeCmd.Flags().StringVar(&projectPath, "project", "", "Project path (auto-detected from git remote, required otherwise)")

	// GitHub Enterprise Server: override the GitHub API host. Default
	// (empty) targets api.github.com. Set to your GHES API host (e.g.
	// "ghes.example.com" or "ghes.example.com/api/v3") to scan a
	// self-hosted instance. Auth via GH_TOKEN / GH_ENTERPRISE_TOKEN.
	analyzeCmd.Flags().StringVar(&githubURL, "github-url", "", "GitHub Enterprise Server API host (empty = api.github.com)")

	// Provider override. Forces GitHub or GitLab without pinning a host —
	// the host is still auto-detected from the git remote (or defaults to
	// the SaaS host). Use it when auto-detection cannot tell a corporate
	// GitHub Enterprise Server host apart from self-hosted GitLab. For
	// pinning a specific host/remote, use --github-url / --gitlab-url.
	analyzeCmd.Flags().StringVar(&providerFlag, "provider", "", "Force provider: 'github' or 'gitlab' (overrides auto-detection; host still auto-detected)")

	// Optional flags with defaults
	analyzeCmd.Flags().StringVar(&configFile, "config", ".plumber.yaml", "Path to .plumber.yaml config file")
	analyzeCmd.Flags().Float64Var(&threshold, "threshold", 100, "Deprecated: minimum percentage of passing controls, 0-100; use --min-points / --min-score instead")
	analyzeCmd.Flags().StringVar(&minScore, "min-score", "", "Minimum Plumber Score letter to pass, A-E (e.g. B fails on C, D, E)")
	analyzeCmd.Flags().Float64Var(&minPoints, "min-points", 100, "Minimum Plumber Score points to pass, 0-100 (default 100: any finding fails)")
	analyzeCmd.Flags().StringVar(&defaultBranch, "branch", "", "Branch to analyze (defaults to project's default branch)")
	analyzeCmd.Flags().BoolVar(&printOutput, "print", true, "Print the human-readable report (and, on a terminal, the progress bar); JSON/SARIF file outputs are unaffected")
	analyzeCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write JSON results to file")
	analyzeCmd.Flags().StringVar(&debugFile, "debug", "", "Write a markdown report of every GitHub request and the rate limit to file (bare --debug: "+defaultDebugFile+")")
	analyzeCmd.Flags().Lookup("debug").NoOptDefVal = defaultDebugFile
	analyzeCmd.Flags().StringVar(&pbomFile, "pbom", "", "Write PBOM (Pipeline Bill of Materials) to file")
	analyzeCmd.Flags().StringVar(&pbomCycloneDXFile, "pbom-cyclonedx", "", "Write PBOM in CycloneDX format (for security tool integration)")
	analyzeCmd.Flags().StringVar(&sarifFile, "sarif", "", "Write SARIF 2.1.0 results to file (for GitHub Code Scanning / GitLab Security Dashboard)")
	analyzeCmd.Flags().StringVar(&glsastFile, "glsast", "", "Write a GitLab SAST report (gl-sast-report.json) to file (for the GitLab Security Dashboard / MR widget)")
	analyzeCmd.Flags().StringVar(&junitFile, "junit", "", "Write a JUnit XML report to file (for GitLab MR test summary widgets)")
	analyzeCmd.Flags().StringVar(&csvFile, "csv", "", "Write CSV results to file")
	analyzeCmd.Flags().StringVar(&ocsfFile, "ocsf", "", "Write OCSF Compliance Finding results (JSON array) to file (for OCSF-consuming tools and GRC platforms)")
	analyzeCmd.Flags().BoolVar(&mrComment, "mr-comment", false, "Post/update a compliance comment on the merge request (requires api scope token; only works in merge request pipelines)")
	analyzeCmd.Flags().BoolVar(&badge, "badge", false, "Create/update a Plumber compliance badge on the project (requires api scope; only runs on default branch)")
	analyzeCmd.Flags().BoolVar(&showScore, "score", false, "Banner: letter score, points, bar, severity counts on stdout; points + score in JSON, PBOM, CycloneDX; badge shows letter when set")
	analyzeCmd.Flags().BoolVar(&showScorePoint, "score-point", false, "Like --score plus full points breakdown in stdout and MR comment; overrides --score when both are set")
	analyzeCmd.Flags().BoolVar(&pushScore, "score-push", false, "Publish this repo's Plumber Score to the hosted badge service (CI only; needs a CI OIDC id-token, so a local run is a no-op)")
	analyzeCmd.Flags().StringVar(&scoreEndpoint, "score-endpoint", "", "Score service base URL (default https://score.getplumber.io); override only for a self-hosted score service")
	analyzeCmd.Flags().StringVar(&platformURL, "platform", "", "Plumber platform base URL; turns on platform mode (policies and collected data come from the platform) and pushes this run's full results there over CI OIDC, taking precedence over --score-push")
	analyzeCmd.Flags().BoolVar(&platformAllowHTTP, "platform-allow-http", false, "Allow --platform to be plain http for a non-loopback host; without it, http to anything but localhost/127.0.0.0/8/::1 is refused before any credential is sent")
	analyzeCmd.Flags().StringVar(&controlsFilter, "controls", "", "Run only listed controls (comma-separated)")
	analyzeCmd.Flags().StringVar(&skipControls, "skip-controls", "", "Skip listed controls (comma-separated)")
	analyzeCmd.Flags().BoolVar(&noControls, "no-controls", false, "Run no controls at all: collect the pipeline and write the requested inventory artifacts (PBOM, JSON, CSV, OCSF), skip evaluation, withhold the score, and never fail the gate")
	analyzeCmd.Flags().BoolVar(&failWarnings, "fail-warnings", false, "Treat configuration warnings as errors (exit 2)")
	analyzeCmd.Flags().StringVar(&ciConfigPath, "ci-config-path", "", "Override the CI configuration file path (default: auto-detected from GitLab project settings, usually .gitlab-ci.yml)")
	analyzeCmd.Flags().StringVar(&scoreProfile, "score-profile", defaultScoreProfile, "Scoring formula: v4 (attack paths, default) or v3 (per-code severities)")

	for flag, envKey := range envKeys {
		if f := analyzeCmd.Flags().Lookup(flag); f != nil {
			f.Usage += " (env: " + envKey + ")"
		}
	}
}

// resolveProvider applies the provider-selection precedence and returns the
// chosen provider ("github"/"gitlab") plus a short, user-facing reason for
// the detection banner. Returns ("", "") when neither a flag nor a git remote
// can determine it (not in a repo, no provider flag).
func resolveProvider(provider string, gitlabURLFromFlag, githubURLFromFlag bool, remoteInfo *utils.GitRemoteInfo) (string, string) {
	switch {
	case githubURLFromFlag:
		return "github", "set by --github-url"
	case gitlabURLFromFlag:
		return "gitlab", "set by --gitlab-url"
	case provider == "github":
		return "github", "set by --provider github"
	case provider == "gitlab":
		return "gitlab", "set by --provider gitlab"
	case remoteInfo != nil:
		return remoteInfo.Provider, remoteInfo.ProviderReason
	default:
		return "", ""
	}
}

// providerDisplayName maps the canonical provider id to its human-readable
// name for the report header.
func providerDisplayName(provider string) string {
	if provider == "github" {
		return "GitHub"
	}
	return "GitLab"
}

// headerRow is one label/value pair in the run header block.
type headerRow struct{ label, value string }

// buildRunHeaderRows derives the run-header rows from the provider, analysis
// result, and configuration. It holds all the condition-dependent logic
// (platform/host selection, optional config path, CI-config-source mapping) so
// it can be unit-tested without capturing stdout; renderRunHeader only formats
// what this returns.
func buildRunHeaderRows(providerName string, result *control.AnalysisResult, conf *configuration.Configuration) []headerRow {
	rows := []headerRow{{"Project", result.ProjectPath}}

	platform := providerDisplayName(providerName)
	switch {
	case providerName == "gitlab" && conf.GitlabURL != "":
		platform += " · " + conf.GitlabURL
	case providerName == "github" && conf.GithubAPIHost != "":
		platform += " · " + conf.GithubAPIHost
	}
	rows = append(rows, headerRow{"Platform", platform})
	if providerName == "github" {
		rows = append(rows, headerRow{"Auth", githubAuthValue(conf.GithubAPIHost)})
	}

	// In platform mode the controls, their configuration and the verdict all
	// come from the platform's policies (spec s2). Naming a local file (or
	// the built-in default) here would assert a configuration this run did
	// not evaluate, which is the wrong-verdict reading the mode exists to
	// remove (QUESTIONS row 44).
	switch {
	case platformPolicyMode(conf.NoControls):
		rows = append(rows, headerRow{"Config", "the platform's policies"})
	case conf.ConfigFilePath != "":
		rows = append(rows, headerRow{"Config", conf.ConfigFilePath})
	}
	switch result.CIConfigSource {
	case "local":
		rows = append(rows, headerRow{"CI config", "local file"})
	case "remote":
		rows = append(rows, headerRow{"CI config", "fetched from " + providerDisplayName(providerName)})
	}
	// Say it once, in the header, so the report never looks like a scan that
	// found nothing wrong.
	if conf.NoControls {
		rows = append(rows, headerRow{"Controls", "none (--no-controls)"})
	}

	return rows
}

// renderRunHeader prints the single structured block that identifies the run:
// project, platform (with instance URL/host), config file, and CI-config
// source. It is the one place this metadata is shown — the per-step stderr
// echoes it used to duplicate have been removed.
func renderRunHeader(p plumberprovider.Provider, result *control.AnalysisResult, conf *configuration.Configuration) {
	rows := buildRunHeaderRows(p.Name(), result, conf)

	fmt.Println()
	for _, r := range rows {
		fmt.Printf("  %s  %s\n", styleMuted.Render(fmt.Sprintf("%-9s", r.label)), styleTitle.Render(r.value))
	}
	fmt.Println()
}

// builtinDefaultConfigSource labels a config loaded from the binary's embedded
// default (no local file, no explicit --config). It shows up as the
// `plumberConfig.source` in the JSON report and after "Using configuration:".
const builtinDefaultConfigSource = "built-in default"

// loadConfigOrOffer loads the Plumber config. If the file exists it is used.
// If it is missing:
//   - configExplicit (a --config path the user asked for) is a hard error —
//     we do not silently swap in the default for a file they named.
//   - otherwise this is a zero-config run: fall back to the embedded default
//     so the scan runs with no setup. No prompt, so a terminal and a CI job
//     behave identically (a wizard prompt would hang a non-interactive run).
func loadConfigOrOffer(cfgFile string, configExplicit bool) (*configuration.PlumberConfig, string, []string, error) {
	pc, path, warnings, err := configuration.LoadPlumberConfig(cfgFile)
	if err == nil {
		return pc, path, warnings, nil
	}

	if !errors.Is(err, configuration.ErrConfigNotFound) {
		return nil, "", nil, fmt.Errorf("configuration error: %w", err)
	}

	// A specific --config path was requested but is absent: user error, fail.
	if configExplicit {
		return nil, "", nil, fmt.Errorf(errConfigFileNotFound, err)
	}

	return loadEmbeddedDefaultConfig()
}

// loadEmbeddedDefaultConfig parses the default .plumber.yaml compiled into the
// binary and notes on stderr that it is in use, pointing at the commands to
// author a project-specific config. This is the zero-config path: no local
// .plumber.yaml and no explicit --config, so Plumber scans with its shipped
// defaults instead of prompting or refusing to run.
func loadEmbeddedDefaultConfig() (*configuration.PlumberConfig, string, []string, error) {
	pc, path, warnings, err := configuration.LoadPlumberConfigFromBytes(defaultconfig.Get(), builtinDefaultConfigSource)
	if err != nil {
		return nil, "", nil, fmt.Errorf("failed to load built-in default config: %w", err)
	}
	// Silent in platform mode: the embedded default is still loaded (the
	// collection needs a configuration to run), but it is not what produced
	// the verdict, so announcing it - and telling the operator to author
	// their own - would point them at a file the report never used (spec
	// s2). The run header says where the configuration came from instead.
	if !platformPolicyMode(noControls) {
		fmt.Fprintln(os.Stderr, "No .plumber.yaml found; using Plumber's built-in default configuration.")
		fmt.Fprintln(os.Stderr, "Generate your own with 'plumber config generate' ('plumber config init' for the interactive wizard); see the default with 'plumber config view'.")
	}
	return pc, path, warnings, nil
}

// analyzeFlags bundles the parsed flag-changed booleans so they don't have to
// be re-queried throughout the call chain.
type analyzeFlags struct {
	gitlabURLFromFlag bool
	githubURLFromFlag bool
	projectFromFlag   bool
	branchFromFlag    bool
}

func readAnalyzeFlags(cmd *cobra.Command) analyzeFlags {
	return analyzeFlags{
		gitlabURLFromFlag: cmd.Flags().Changed("gitlab-url"),
		githubURLFromFlag: cmd.Flags().Changed("github-url"),
		projectFromFlag:   cmd.Flags().Changed("project"),
		branchFromFlag:    cmd.Flags().Changed("branch"),
	}
}

// validateProviderFlags returns an error for mutually exclusive or contradictory
// provider flag combinations.
func validateProviderFlags(flags analyzeFlags) error {
	if flags.gitlabURLFromFlag && flags.githubURLFromFlag {
		return fmt.Errorf("--gitlab-url and --github-url are mutually exclusive; pass one to select the provider explicitly")
	}
	switch providerFlag {
	case "", "github", "gitlab":
	default:
		return fmt.Errorf("--provider must be 'github' or 'gitlab' (got %q)", providerFlag)
	}
	if providerFlag == "gitlab" && flags.githubURLFromFlag {
		return fmt.Errorf("--provider gitlab conflicts with --github-url; use --gitlab-url to pin a GitLab host")
	}
	if providerFlag == "github" && flags.gitlabURLFromFlag {
		return fmt.Errorf("--provider github conflicts with --gitlab-url; use --github-url to pin a GitHub host")
	}
	return nil
}

// parseControlsFilters validates and parses the --controls / --skip-controls
// flags. On a linked run the validation still applies, but the returned
// filters are always empty: the platform's resolved policies decide which
// controls run, so a local job-level filter is ignored the same way a local
// threshold is (row 64).
func parseControlsFilters() (includeOnly, skip []string, err error) {
	if controlsFilter != "" && skipControls != "" {
		return nil, nil, fmt.Errorf("--controls and --skip-controls cannot be used together")
	}
	// "evaluate nothing" and "evaluate this subset" are contradictory
	// requests. Letting one silently win would hide a broken CI invocation.
	if noControls && (controlsFilter != "" || skipControls != "") {
		return nil, nil, fmt.Errorf("--no-controls cannot be combined with --controls / --skip-controls: it runs no control at all")
	}
	includeOnly, err = parseControlsFilter(controlsFilter)
	if err != nil {
		return nil, nil, err
	}
	skip, err = parseControlsFilter(skipControls)
	if err != nil {
		return nil, nil, err
	}
	// A linked run evaluates the platform's policies, and the platform's
	// policy configuration is the ONLY way to exclude a control from it
	// (platform decision row 64). A job-level filter here silently changed
	// what every resolved policy evaluated and pushed, which is the same
	// wrong-verdict failure platform mode exists to remove. The validation
	// above still runs: a contradictory invocation is a broken pipeline in
	// either mode, and platformModeNotices says the flags were ignored.
	if platformPolicyMode(noControls) {
		return nil, nil, nil
	}
	return includeOnly, skip, nil
}

// dispatchGitHub runs the GitHub analysis path and returns its result.
// It is called after provider resolution confirms provider == "github".
func dispatchGitHub(flags analyzeFlags, remoteInfo *utils.GitRemoteInfo, controlsFilterList, skipControlsList []string) error {
	if flags.projectFromFlag {
		ref := ""
		if flags.branchFromFlag {
			ref = defaultBranch
		}
		return runGitHubAnalyzeRemote(githubURL, projectPath, ref, controlsFilterList, skipControlsList)
	}
	if remoteInfo == nil {
		return fmt.Errorf("GitHub local scan needs a git repository (run inside a clone), or pass --project owner/repo for a remote scan")
	}
	return runGitHubAnalyze(remoteInfo, controlsFilterList, skipControlsList)
}

// gitLabRemoteInfo holds the three fields extracted from a GitRemoteInfo that
// the GitLab path needs; avoids passing the full struct deep into helpers.
type gitLabRemoteInfo struct {
	repoRoot    string
	remoteURL   string
	projectPath string
}

// resolveGitLabTarget fills in gitlabURL and projectPath from flags / git remote
// and returns the per-repo git metadata needed for local-project detection.
func resolveGitLabTarget(flags analyzeFlags, remoteInfo *utils.GitRemoteInfo) (gitLabRemoteInfo, error) {
	var info gitLabRemoteInfo
	if remoteInfo != nil {
		info.repoRoot = remoteInfo.RepoRoot
		info.remoteURL = remoteInfo.URL
		info.projectPath = remoteInfo.ProjectPath
	}

	if !flags.gitlabURLFromFlag {
		if remoteInfo != nil {
			gitlabURL = remoteInfo.URL
		} else {
			gitlabURL = "https://gitlab.com"
		}
	}
	if !flags.projectFromFlag && remoteInfo != nil {
		projectPath = remoteInfo.ProjectPath
	}

	if gitlabURL == "" {
		return info, fmt.Errorf("GitLab URL is required: pass --gitlab-url <url> or run inside a git clone so it can be auto-detected")
	}
	if projectPath == "" {
		return info, fmt.Errorf("--project is required (could not auto-detect from git remote)")
	}
	return info, nil
}

// resolveGitLabToken returns the GITLAB_TOKEN or an informative error.
func resolveGitLabToken(flags analyzeFlags) (string, error) {
	token := os.Getenv("GITLAB_TOKEN")
	if token != "" {
		return token, nil
	}
	// Platform mode is the case a personal token exists to avoid. The
	// project's settings, its resolved CI configuration and its policy set
	// all come from the platform over a CI-native OIDC id-token, so
	// demanding a GITLAB_TOKEN before the run has even started would refuse
	// the exact setup #368 is for.
	//
	// This is a permission to CONTINUE, not a promise that everything
	// works. Whatever the migration has not moved yet still tries the API,
	// fails, and is reported not_evaluable by its own lane - which is the
	// documented behaviour for a collection that has not been switched
	// over. A run that produces an honest partial report beats one that
	// produces nothing.
	if push, _ := effectivePlatformPush(); push {
		return "", nil
	}
	// Only nudge toward GitHub when GitLab was auto-detected — if the user
	// picked GitLab explicitly, the GHES hint is just noise.
	if providerFlag == "" && !flags.gitlabURLFromFlag {
		host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(gitlabURL, "/"), "https://"), "http://")
		return "", fmt.Errorf("GITLAB_TOKEN environment variable is required for GitLab analysis. "+
			"If %s is actually a GitHub Enterprise Server instance, scan it as GitHub instead with: plumber analyze --provider github (or --github-url %s)", host, host)
	}
	return "", fmt.Errorf("GITLAB_TOKEN environment variable is required for GitLab analysis")
}

// applyConfigWarnings prints validation warnings and returns an error when
// --fail-warnings is set.
func applyConfigWarnings(warnings []string) error {
	if len(warnings) == 0 {
		return nil
	}
	fmt.Fprintf(os.Stderr, "Configuration validation warnings:\n")
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "  - %s\n", w)
	}
	if failWarnings {
		return fmt.Errorf("configuration has %d warning(s) and --fail-warnings is set", len(warnings))
	}
	return nil
}

// buildGitLabConf constructs the analysis Configuration from the already-resolved inputs.
func buildGitLabConf(
	cleanGitlabURL, gitlabToken string,
	flags analyzeFlags,
	remote gitLabRemoteInfo,
	plumberConfig *configuration.PlumberConfig,
	controlsFilterList, skipControlsList []string,
) *configuration.Configuration {
	conf := configuration.NewDefaultConfiguration()
	conf.GitlabURL = cleanGitlabURL
	conf.GitlabToken = gitlabToken
	conf.ProjectPath = projectPath
	conf.Branch = defaultBranch
	conf.PlumberConfig = plumberConfig
	conf.GitRepoRoot = remote.repoRoot
	applyControlScope(conf, controlsFilterList, skipControlsList)
	conf.CIConfigPathOverride = ciConfigPath

	// Does the repository in the working directory hold the project being
	// analyzed? This is a fact about the checkout, and nothing the operator
	// typed changes it.
	//
	// The comparison ignores the URL scheme. ParseGitRemoteURL normalizes
	// every remote to https://host, so comparing it whole against a plain-http
	// --gitlab-url (a self-hosted instance without TLS) could never match and
	// the CI-config digest was silently never computed for such instances.
	// The scheme is transport, not identity; host, port and project path
	// still have to agree exactly.
	checkoutIsProject := remote.repoRoot != "" &&
		equalIgnoringScheme(remote.remoteURL, cleanGitlabURL) &&
		remote.projectPath == projectPath
	conf.CheckoutIsAnalyzedProject = checkoutIsProject

	// Whether to READ the CI configuration from that checkout is a different
	// question, and naming a project answers it: "analyse exactly that
	// project, ignore pwd" (symmetric CLI semantics with the GitHub path).
	// The two conditions are kept apart because platform mode's config
	// digest needs the first and must not be gated on the second.
	explicitProject := flags.gitlabURLFromFlag || flags.projectFromFlag
	conf.IsLocalProject = checkoutIsProject && !explicitProject

	return conf
}

// envKeys maps each analyze flag to the environment variable that overrides it
// when the flag is not set explicitly on the command line (flags always win).
var envKeys = map[string]string{
	"gitlab-url":          "PLUMBER_ANALYZE_GITLAB_URL",
	"github-url":          "PLUMBER_ANALYZE_GITHUB_URL",
	"project":             "PLUMBER_ANALYZE_PROJECT",
	"provider":            "PLUMBER_ANALYZE_PROVIDER",
	"branch":              "PLUMBER_ANALYZE_BRANCH",
	"config":              "PLUMBER_ANALYZE_CONFIG",
	"threshold":           "PLUMBER_ANALYZE_THRESHOLD",
	"min-score":           "PLUMBER_ANALYZE_MIN_SCORE",
	"min-points":          "PLUMBER_ANALYZE_MIN_POINTS",
	"print":               "PLUMBER_ANALYZE_PRINT",
	"output":              "PLUMBER_ANALYZE_OUTPUT",
	"pbom":                "PLUMBER_ANALYZE_PBOM",
	"pbom-cyclonedx":      "PLUMBER_ANALYZE_PBOM_CYCLONEDX",
	"sarif":               "PLUMBER_ANALYZE_SARIF",
	"glsast":              "PLUMBER_ANALYZE_GLSAST",
	"junit":               "PLUMBER_ANALYZE_JUNIT",
	"csv":                 "PLUMBER_ANALYZE_CSV",
	"ocsf":                "PLUMBER_ANALYZE_OCSF",
	"mr-comment":          "PLUMBER_ANALYZE_MR_COMMENT",
	"badge":               "PLUMBER_ANALYZE_BADGE",
	"score":               "PLUMBER_ANALYZE_SCORE",
	"score-point":         "PLUMBER_ANALYZE_SCORE_POINT",
	"score-push":          "PLUMBER_ANALYZE_SCORE_PUSH",
	"score-endpoint":      "PLUMBER_ANALYZE_SCORE_ENDPOINT",
	"platform":            "PLUMBER_ANALYZE_PLATFORM",
	"platform-allow-http": "PLUMBER_ANALYZE_PLATFORM_ALLOW_HTTP",
	"controls":            "PLUMBER_ANALYZE_CONTROLS",
	"skip-controls":       "PLUMBER_ANALYZE_SKIP_CONTROLS",
	"no-controls":         "PLUMBER_ANALYZE_NO_CONTROLS",
	"fail-warnings":       "PLUMBER_ANALYZE_FAIL_WARNINGS",
	"ci-config-path":      "PLUMBER_ANALYZE_CI_CONFIG_PATH",
	"verbose":             "PLUMBER_ANALYZE_VERBOSE",
	"debug":               "PLUMBER_ANALYZE_DEBUG",
	"score-profile":       "PLUMBER_ANALYZE_SCORE_PROFILE",
}

func envStringFallback(cmd *cobra.Command, flag, envKey string, dest *string) error {
	if !cmd.Flags().Changed(flag) {
		if v := os.Getenv(envKey); v != "" {
			*dest = v
			// Mark the flag as set so a value provided via a PLUMBER_ANALYZE_*
			// env var drives provider/host/project selection exactly like the
			// equivalent flag. The GitLab CI component passes coordinates as env
			// vars, not flags; without this the provider stays undetermined and
			// the host gets overwritten with the gitlab.com default.
			if err := cmd.Flags().Set(flag, v); err != nil {
				return fmt.Errorf("apply %s: %w", envKey, err)
			}
		}
	}
	return nil
}

func envBoolFallback(cmd *cobra.Command, flag, envKey string, dest *bool) error {
	if !cmd.Flags().Changed(flag) {
		if v := os.Getenv(envKey); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid value for %s: %q: %w", envKey, v, err)
			}
			*dest = b
		}
	}
	return nil
}

// resolveGateFlags validates the pass/fail gate flags after the env fallbacks
// ran and records which gate is active. The default gate is the Plumber Score
// (--min-points 100: any finding fails, exactly the behavior the old default
// --threshold 100 had). Supplying the deprecated --threshold switches back to
// the legacy passing-controls percentage and warns; combining it with the
// score gate flags is an error.
func resolveGateFlags(cmd *cobra.Command) error {
	thresholdSet = cmd.Flags().Changed("threshold") || os.Getenv(envKeys["threshold"]) != ""
	minPointsSet = cmd.Flags().Changed("min-points") || os.Getenv(envKeys["min-points"]) != ""

	if thresholdSet && (minPointsSet || minScore != "") {
		return fmt.Errorf("the deprecated --threshold cannot be combined with --min-points / --min-score; drop --threshold")
	}
	if thresholdSet {
		fmt.Fprintf(os.Stderr, "Warning: --threshold is deprecated and will be removed in a future release; gate on the Plumber Score with --min-points (0-100) or --min-score (A-E) instead. See https://getplumber.io/docs/plumber-score\n")
		// Inverted comparison so NaN fails closed: ParseFloat accepts "nan",
		// which every ordered comparison answers false — `< 0 || > 100` would
		// let it through and the gate could then never fail.
		if !(threshold >= 0 && threshold <= 100) {
			return fmt.Errorf("threshold must be between 0 and 100")
		}
		return nil
	}
	if !(minPoints >= 0 && minPoints <= 100) {
		return fmt.Errorf("min-points must be between 0 and 100")
	}
	if minScore != "" {
		minScore = strings.ToUpper(strings.TrimSpace(minScore))
		if control.ScoreLetterRank(minScore) == 0 {
			return fmt.Errorf("min-score must be one of A, B, C, D, E")
		}
	}
	return nil
}

// validateScoreProfile refuses anything but "v3" or "v4", case-insensitive
// and trimmed; everything downstream (control.ScoreProfile, the formula
// switch in control.ComputeScoreForProfile) trusts this already ran.
func validateScoreProfile(p string) error {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "v3", "v4":
		return nil
	}
	return fmt.Errorf("--score-profile must be v3 or v4 (got %q)", p)
}

// scoreProfileV4 reports whether score was actually priced under the
// contextual (attack-path) formula, not merely whether --score-profile v4
// was requested: control.ComputeScoreForProfile falls back to plain v3
// pricing when the situation facts never evaluated (invariant I3, never a
// fake verdict; control/score_profile.go's situationUnavailable), and the
// fallback's ProfileID stays "scoring-v3" even though control.ScoreProfile
// itself still reads "v4". Gating every v4-only render block on the bare
// flag would show that fallback's real v3-priced findings under this
// run's v4 severity defaults (Low for everything but a gate code),
// understating a finding the banner's own v3 score prices at its full
// registered severity. Every render decision in this file and in
// render_details.go reads this, never control.ScoreProfile directly.
func scoreProfileV4(score *control.PlumberScoreResult) bool {
	return score != nil && score.ProfileID == control.PlumberScoreProfileIDV4
}

func envFloat64Fallback(cmd *cobra.Command, flag, envKey string, dest *float64) error {
	if !cmd.Flags().Changed(flag) {
		if v := os.Getenv(envKey); v != "" {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return fmt.Errorf("invalid value for %s: %q: %w", envKey, v, err)
			}
			*dest = f
		}
	}
	return nil
}

func runAnalyze(cmd *cobra.Command, args []string) error {
	useReportColor(detectTermCaps().Color)
	if err := envBoolFallback(cmd, "verbose", envKeys["verbose"], &verbose); err != nil {
		return err
	} else if verbose {
		logrus.SetLevel(logrus.DebugLevel)
	} else {
		logrus.SetLevel(logrus.WarnLevel)
	}

	// Apply environment variable fallbacks; CLI flags always take precedence.
	// The string fallbacks mark the flag as set, so env-provided coordinates
	// select the provider/host/project exactly like flags (the GitLab CI
	// component passes them as PLUMBER_ANALYZE_* env vars, not flags).
	for _, apply := range []func() error{
		func() error { return envStringFallback(cmd, "gitlab-url", envKeys["gitlab-url"], &gitlabURL) },
		func() error { return envStringFallback(cmd, "github-url", envKeys["github-url"], &githubURL) },
		func() error { return envStringFallback(cmd, "project", envKeys["project"], &projectPath) },
		func() error { return envStringFallback(cmd, "provider", envKeys["provider"], &providerFlag) },
		func() error { return envStringFallback(cmd, "branch", envKeys["branch"], &defaultBranch) },
		func() error { return envStringFallback(cmd, "config", envKeys["config"], &configFile) },
		func() error { return envStringFallback(cmd, "output", envKeys["output"], &outputFile) },
		func() error { return resolveDebugFile(cmd) },
		func() error { return envStringFallback(cmd, "pbom", envKeys["pbom"], &pbomFile) },
		func() error {
			return envStringFallback(cmd, "pbom-cyclonedx", envKeys["pbom-cyclonedx"], &pbomCycloneDXFile)
		},
		func() error { return envStringFallback(cmd, "sarif", envKeys["sarif"], &sarifFile) },
		func() error { return envStringFallback(cmd, "glsast", envKeys["glsast"], &glsastFile) },
		func() error { return envStringFallback(cmd, "junit", envKeys["junit"], &junitFile) },
		func() error { return envStringFallback(cmd, "csv", envKeys["csv"], &csvFile) },
		func() error { return envStringFallback(cmd, "ocsf", envKeys["ocsf"], &ocsfFile) },
		func() error {
			return envStringFallback(cmd, "score-endpoint", envKeys["score-endpoint"], &scoreEndpoint)
		},
		func() error { return envStringFallback(cmd, "platform", envKeys["platform"], &platformURL) },
		func() error {
			return envBoolFallback(cmd, "platform-allow-http", envKeys["platform-allow-http"], &platformAllowHTTP)
		},
		func() error { return envStringFallback(cmd, "controls", envKeys["controls"], &controlsFilter) },
		func() error { return envStringFallback(cmd, "skip-controls", envKeys["skip-controls"], &skipControls) },
		func() error {
			return envStringFallback(cmd, "ci-config-path", envKeys["ci-config-path"], &ciConfigPath)
		},
		func() error {
			return envStringFallback(cmd, "score-profile", envKeys["score-profile"], &scoreProfile)
		},
		func() error { return envFloat64Fallback(cmd, "threshold", envKeys["threshold"], &threshold) },
		func() error { return envStringFallback(cmd, "min-score", envKeys["min-score"], &minScore) },
		func() error { return envFloat64Fallback(cmd, "min-points", envKeys["min-points"], &minPoints) },
		func() error { return envBoolFallback(cmd, "print", envKeys["print"], &printOutput) },
		func() error { return envBoolFallback(cmd, "mr-comment", envKeys["mr-comment"], &mrComment) },
		func() error { return envBoolFallback(cmd, "badge", envKeys["badge"], &badge) },
		func() error { return envBoolFallback(cmd, "score", envKeys["score"], &showScore) },
		func() error { return envBoolFallback(cmd, "score-point", envKeys["score-point"], &showScorePoint) },
		func() error { return envBoolFallback(cmd, "score-push", envKeys["score-push"], &pushScore) },
		func() error { return envBoolFallback(cmd, "fail-warnings", envKeys["fail-warnings"], &failWarnings) },
		func() error { return envBoolFallback(cmd, "no-controls", envKeys["no-controls"], &noControls) },
	} {
		if err := apply(); err != nil {
			return err
		}
	}

	// envStringFallback marks --config as changed when PLUMBER_ANALYZE_CONFIG
	// is set, so this one check covers both an explicit flag and the env var.
	configExplicitlySet = cmd.Flags().Changed("config")

	// The positional target is applied after the env fallbacks so that a
	// coordinate given both ways is checked for agreement, and before the
	// flags are read so that everything downstream sees it as flags.
	if len(args) == 1 {
		target, err := parseAnalyzeTarget(args[0], providerFlag)
		if err != nil {
			return err
		}
		if err := applyAnalyzeTarget(cmd.Flags(), target); err != nil {
			return err
		}
	}

	flags := readAnalyzeFlags(cmd)

	if err := validateProviderFlags(flags); err != nil {
		return err
	}

	if err := resolveGateFlags(cmd); err != nil {
		return err
	}

	if err := validateScoreProfile(scoreProfile); err != nil {
		return err
	}
	control.ScoreProfile = strings.ToLower(strings.TrimSpace(scoreProfile))

	controlsFilterList, skipControlsList, err := parseControlsFilters()
	if err != nil {
		return err
	}

	remoteInfo := utils.DetectGitRemote()

	providerName, _ := resolveProvider(providerFlag, flags.gitlabURLFromFlag, flags.githubURLFromFlag, remoteInfo)
	if providerName == "" {
		return fmt.Errorf("could not determine the provider: not in a git repository and no provider flag set. " +
			"Pass --provider github|gitlab, or --github-url <host> / --gitlab-url <url> to target a specific instance")
	}

	if providerName == "github" {
		return dispatchGitHub(flags, remoteInfo, controlsFilterList, skipControlsList)
	}
	if debugFile != "" {
		logrus.Warn("--debug reports GitHub requests only; no report is written for a GitLab analyze")
	}

	remote, err := resolveGitLabTarget(flags, remoteInfo)
	if err != nil {
		return err
	}

	gitlabToken, err := resolveGitLabToken(flags)
	if err != nil {
		return err
	}

	cleanGitlabURL := strings.TrimSuffix(gitlabURL, "/")

	plumberConfig, configPath, configWarnings, err := loadConfigOrOffer(configFile, configExplicitlySet)
	if err != nil {
		return err
	}
	if err := applyConfigWarnings(configWarnings); err != nil {
		return err
	}

	if printOutput {
		printBanner()
	}

	conf := buildGitLabConf(cleanGitlabURL, gitlabToken, flags, remote, plumberConfig, controlsFilterList, skipControlsList)
	conf.ConfigFilePath = configPath
	platformModeNotices(conf)

	p, ok := plumberprovider.Get("gitlab")
	if !ok {
		return fmt.Errorf("gitlab provider not registered")
	}

	// Platform mode resolves its policy set, snapshot and CI configuration
	// BEFORE collection, because what it resolves decides which lanes
	// collection needs to run at all. Returns nil (and changes nothing)
	// unless --platform is set. A non-nil error is a configuration error
	// (row 46: a plain-http endpoint refused without --platform-allow-http)
	// and fails the run before any credential is sent.
	rc, err := setupPlatformMode(p, conf)
	if err != nil {
		return err
	}
	conf.PlatformRun = rc
	applyCollectionScope(p, conf)
	reportPlatformMode(conf.PlatformRun)

	return runWithProvider(p, cmd, conf, controlsFilterList, skipControlsList)
}

// parseControlsFilter parses and validates a comma separated control list.
func parseControlsFilter(raw string) ([]string, error) {
	// Empty flag means that no filter,
	// so keep current behavior (all controls run).
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	// Resolve valid names from the same schema used by .plumber.yaml validation.
	validControls := configuration.ValidControlNames()
	validSet := make(map[string]struct{}, len(validControls))
	for _, control := range validControls {
		validSet[control] = struct{}{}
	}

	controls := make([]string, 0)
	controlsSet := make(map[string]struct{})
	unknown := make([]string, 0)
	unknownSet := make(map[string]struct{})

	for _, part := range strings.Split(raw, ",") {
		control := strings.TrimSpace(part)
		if control == "" {
			continue
		}

		// Collecting unknown names so it can return one actionable error.
		if _, ok := validSet[control]; !ok {
			if _, seen := unknownSet[control]; !seen {
				unknownSet[control] = struct{}{}
				unknown = append(unknown, control)
			}
			continue
		}

		// Keeps the first occurrence only,
		// it will avoid duplicate work downstream.
		if _, seen := controlsSet[control]; seen {
			continue
		}
		controlsSet[control] = struct{}{}
		controls = append(controls, control)
	}

	if len(unknown) > 0 {
		sort.Strings(unknown)
		sort.Strings(validControls)
		var b strings.Builder
		b.WriteString("unknown control names: ")
		b.WriteString(strings.Join(unknown, ", "))
		b.WriteString("\n\nValid controls:\n")
		for _, name := range validControls {
			b.WriteString("  - ")
			b.WriteString(name)
			b.WriteString("\n")
		}
		return nil, fmt.Errorf("%s", b.String())
	}

	return controls, nil
}

// buildAnalysisJSONReport assembles the ordered analysis JSON payload. The
// same bytes are written to --output and pushed to the score service, so the
// stored badge record and the file on disk can never diverge.
//
// runs and verdict are the platform-mode inputs (spec s5), nil everywhere
// else: the evaluated policy runs become the `policies` array, and the push
// response's global score becomes the single top-level `plumberScore`. Passed
// nil/nil a report is byte-for-byte what it has always been.
func buildAnalysisJSONReport(result *control.AnalysisResult, pc *configuration.PlumberConfig, s complianceSummary, p jsonOutputParams, runs []policyRun, verdict *platformVerdict) ([]byte, error) {
	score, scoreMode, provider, includeOnly, skip :=
		s.score, s.scoreMode, p.provider, p.includeOnly, p.skip
	// Marshal AnalysisResult into a generic map so the per-control
	// `*Result` legacy blocks can sit alongside its existing fields
	// without forcing every consumer to follow the dev's flat-findings
	// shape. The legacy keys (imageForbiddenTagsResult, …) carry the
	// same issues + metrics pair v0.2.x emitted, so downstream tooling
	// parses the dev output unchanged.
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("marshal result: %w", err)
	}
	output := map[string]any{}
	if err := json.Unmarshal(raw, &output); err != nil {
		return nil, fmt.Errorf("unmarshal result: %w", err)
	}
	// The gate that produced `passed` is spelled out next to it: the score
	// gate emits minPoints / minScore; the deprecated --threshold gate emits
	// threshold for the pipelines still supplying it. The compliance
	// percentage itself is gone (#320) — plumberScore is the grade.
	//
	// In platform mode none of them ran (spec s4: every local gate is inert),
	// so none of them is emitted: a minPoints key beside a verdict the
	// platform produced would read as the gate that decided it.
	if !s.platformMode {
		if s.thresholdSet {
			output["threshold"] = s.threshold
		} else {
			if s.pointsGateActive() {
				output["minPoints"] = s.minPoints
			}
			if s.minScore != "" {
				output["minScore"] = s.minScore
			}
		}
	}
	// The reported commit is the resolved one, never the "HEAD" placeholder a
	// --project run leaves in HeadCommitSha (#443). When nothing real
	// resolved, headCommitSha is omitted rather than emitted as "HEAD".
	if result.ArtifactCommitSHA != "" {
		output["headCommitSha"] = result.ArtifactCommitSHA
	} else {
		delete(output, "headCommitSha")
	}
	// The verifier of the hosted score service reads these three keys
	// (monorepo spec 2026-10-30, section 4.1). cliVersion names the binary
	// that produced the report; configFileSha256 is the sha256 of the raw
	// committed .plumber.yaml bytes the run loaded (empty for the embedded
	// default), so the service can compare it with the file at the analyzed
	// commit without parsing; ci names the Actions run, when there is one.
	output["cliVersion"] = Version
	output["configFileSha256"] = configFileSha256(pc)
	if ci, ok := actionsRunInfo(); ok {
		output["ci"] = ci
	}
	// analyzeBranch gets the same treatment: the marshal above seeds it from
	// the raw AnalyzeBranch (which can be the "HEAD" placeholder), so when no
	// real ref resolved it is deleted rather than left leaking that value.
	if result.ArtifactRef != "" {
		output["analyzeBranch"] = result.ArtifactRef
	} else {
		delete(output, "analyzeBranch")
	}
	// The analyzed CI config (the merged pipeline content, #443) is a local
	// artifact for the AI pipeline; it is not exported to the hosted score
	// service, so drop it from the score-push payload. The report on disk keeps
	// it; every other key stays byte-identical between the two.
	if p.forScorePush {
		delete(output, "analyzedCiConfig")
	}
	// capabilities is an inventory ("this job does X"), not a verdict: it
	// carries over --no-controls and platform mode exactly like the PBOM and
	// the platform push (spec 4.4, 6). omitempty by hand, since this report
	// is a map, not a struct: a run that recognized nothing stays
	// byte-identical to a report built before this key existed.
	if len(p.capabilities) > 0 {
		output["capabilities"] = p.capabilities
	}
	output["passed"] = s.passed()
	// `passed` means "the gate was met", and under --no-controls there was no
	// gate to fail. Say so explicitly so a consumer can tell that apart from
	// "everything was checked and is clean" without reading every block.
	if p.noControls {
		output["noControls"] = true
	}
	// !s.platformMode is belt and braces: the summary already leaves score nil
	// in platform mode (buildComplianceSummary), and this is the one place a
	// local grade could still reach the file if that ever changed.
	//
	// scoreWithheld is the terminal banner's own condition: a degraded run
	// shows no score, so its report (and the run cache `plumber explain -a`
	// reads back) carries neither the score nor its path blocks.
	if !scoreWithheld(score, scoreMode, result.DataCollectionDegraded) && !s.platformMode {
		output["plumberScore"] = score
		// Each path's block as the terminal prints it, its findings
		// included, so `plumber explain -a` reads a report back without the
		// run: the block's words come from facts the paths do not carry.
		// The score service has no use for them.
		if len(score.Paths) > 0 && !p.forScorePush {
			output["pathBlocks"] = jsonPathBlocks(score.Paths, result.Findings, defaultBranchOf(result))
		}
	}
	// Platform mode replaces both of the above (spec s5). `passed` is the
	// platform's gate verdict, the only gate there is; `plumberScore` is the
	// platform's own global score and is ABSENT when the push returned none,
	// because the alternative is a locally computed figure the platform never
	// agreed to - exactly the wrong-verdict failure the mode exists to remove
	// (QUESTIONS row 44).
	if s.platformMode {
		output["passed"] = platformGatePassed(verdict)
		output["policies"] = platformPolicyReportEntries(runs)
		if verdict != nil && verdict.GlobalScore != nil {
			output["plumberScore"] = map[string]any{
				"letter": verdict.GlobalScore.Letter,
				"points": verdict.GlobalScore.Points,
			}
		}
	}
	// `partialControls` surfaces the postflight-skipped story so CI
	// consumers can detect "we couldn't fully evaluate X" without
	// scraping the rendered terminal output. Today the only entry
	// is `branchMustBeProtected` when GitHub /branches/{name}/
	// protection 403'd; future controls with similar partial-data
	// modes can append here.
	if partial := partialControlEntries(result); len(partial) > 0 {
		output["partialControls"] = partial
	}
	// plumberConfig makes the report self-describing: the policy that produced
	// this grade, parsed into a structured object (not the verbatim file, so
	// comments and formatting never leave the repo) plus a content hash. The
	// CLI does NOT classify standard-vs-custom (it's the untrusted client); the
	// score service classifies server-side from this object and its hash.
	//
	// Both blocks below are the LOCAL configuration's view: plumberConfig names
	// the local file as the policy that produced the grade, and the per-control
	// *Result blocks are control.GitLabControls(pc) evaluated over the local
	// findings. In platform mode neither is true of this run - the policies
	// produced the verdict, one control set each - so both are omitted rather
	// than published beside a platform score they had no part in. The
	// `policies` array is the per-control view there, and platformMode tells a
	// consumer why the blocks it used to parse are gone.
	if s.platformMode {
		output["platformMode"] = true
		// notEvaluable is the same thing in miniature: a per-control claim
		// keyed on the local catalog, so the top-level key goes with them.
		// The marks themselves are not lost: every applied policy entry
		// carries its own run's marks in its own notEvaluable object
		// (platformPolicyReportEntries).
		delete(output, "notEvaluable")
	} else {
		output["plumberConfig"] = buildPlumberConfigBlock(pc)
		for k, v := range legacyResultsByName(result, pc, provider, includeOnly, skip, p.noControls) {
			output[k] = v
		}
	}

	// Top-level aggregate blocks (pipelineOriginMetrics +
	// pipelineImageMetrics) are populated by the GitLab task path
	// and serialised straight from AnalysisResult. The GitHub path
	// doesn't fill those fields, so inject GitHub-shaped equivalents
	// here from result.GitHubStats — same top-level key slots, GitHub-
	// native counters ("originAction" / "originReusableWorkflow"
	// instead of "originComponent" / "originTemplate"). Keeps the
	// "scroll to the top of analysis.json" experience symmetric
	// across providers.
	if provider == "github" && result.GitHubStats != nil {
		s := result.GitHubStats
		output["pipelineOriginMetrics"] = map[string]any{
			"jobTotal":                             s.JobsTotal,
			"workflowsTotal":                       s.WorkflowsTotal,
			"originAction":                         s.ActionRefsTotal,
			"originActionUnpinned":                 s.ActionRefsUnpinned,
			"originActionTrustedExempt":            s.ActionRefsExempt,
			"originActionNested":                   s.ActionRefsNested,
			"unexpandedActions":                    len(result.UnexpandedActions),
			"originReusableWorkflow":               s.ReusableCalls,
			"originReusableWorkflowSecretsInherit": s.ReusableCallsSecretsInherit,
			"originTotal":                          s.ActionRefsTotal + s.ReusableCalls,
		}
		output["pipelineImageMetrics"] = map[string]any{
			"total": s.ImagesTotal,
		}
	}

	// Drop the flat Rego findings list from the file on both
	// providers. Legacy GitLab consumers parse the per-control
	// *Result blocks (issues/metrics/compliance) and never read
	// `findings`. The GitHub side now ships per-control *Result
	// blocks for every shipping control (the 4 cross-provider ones
	// + 5 GitHub-only added in this session), so the flat array is
	// no longer needed as an escape hatch — keeping it would just
	// duplicate every issue between the top level and the *Result
	// blocks. Cross-provider structural parity > flat-jq convenience.
	delete(output, "findings")

	// Encode with intentional key order so readers see project/context first,
	// scoring next, then per-control *Result blocks (not Go map lexical order).
	return marshalLegacyAnalysisJSONObject(output)
}

// buildPlumberConfigBlock returns the self-describing `plumberConfig` block:
// the policy that produced the run parsed into a structured object (NOT the
// verbatim file — comments and formatting are dropped), its source, and a
// sha256 content hash of that object. Falls back to the embedded default
// (source "default") when no config file was loaded.
func buildPlumberConfigBlock(pc *configuration.PlumberConfig) map[string]any {
	source, rawCfg := "default", ""
	if pc != nil && pc.Raw != "" {
		source, rawCfg = pc.Source, pc.Raw
	}
	if rawCfg == "" {
		rawCfg = string(defaultconfig.Get())
		source = "default"
	}
	policy := parsePolicyObject(rawCfg)
	// Hash the canonical JSON of the parsed policy: encoding/json sorts map
	// keys, so the digest depends only on the policy's content, never on the
	// file's comments, whitespace, or key order.
	canonical, _ := json.Marshal(policy)
	sum := sha256.Sum256(canonical)
	return map[string]any{
		"source":          source,
		"effectivePolicy": policy,
		"hash":            "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// parsePolicyObject parses YAML config text into a JSON-friendly object,
// dropping comments and formatting. yaml.v2 decodes maps as map[any]any, which
// json.Marshal cannot encode, so nested maps are rewritten to string keys.
// Returns an empty object when the text is blank or cannot be parsed.
func parsePolicyObject(rawCfg string) map[string]any {
	if strings.TrimSpace(rawCfg) == "" {
		return map[string]any{}
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(rawCfg), &parsed); err != nil {
		return map[string]any{}
	}
	obj, ok := gitlab.NormalizeYAMLValue(parsed).(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return obj
}

// platformPolicyReportEntries renders the report's `policies` array: one entry
// per resolved policy of every run, in /context order, carrying the same
// findings and the same score the push reports for it (buildPolicyResults),
// so the file and the record cannot disagree about what a policy found.
//
// The two sets are not identical, on purpose: the report lists EVERY resolved
// policy, marking the ones that were not evaluated `applied:false` with a null
// score, while the push omits those entirely (it records results, and there is
// no result to record). The file is the run's own account, and a policy that
// silently vanished from it would read as one that was never assigned.
//
// The finding objects inside an entry are the ones the report already emits
// per control (projectFinding). They are FROZEN bytes: the platform hashes a
// finding object into that finding's identity (#467), so the policy dimension
// is carried by the array entry and nothing is added to a finding.
//
// A run that was not applied carries a null score, null findings and a null
// notEvaluable rather than a zero score and empty collections: it evaluated
// nothing, and an empty verdict would read as a policy that found nothing
// wrong.
//
// notEvaluable is the entry's own copy of the run's marks (control name ->
// reason). It is the only place they reach a machine consumer in platform
// mode: the report's top-level notEvaluable key is deleted there because it
// is keyed on the LOCAL catalog, and a control a policy could not evaluate
// must never read as an evaluated, clean one. It is emitted as an object even
// when the run marked nothing, so a parser reads one shape.
func platformPolicyReportEntries(runs []policyRun) []map[string]any {
	out := make([]map[string]any, 0, len(runs))
	for _, run := range runs {
		var score any
		var findings any
		var notEvaluable any
		if run.Applied {
			// run.Score is nil when this run's own control set evaluated
			// nothing real (row 45: an empty tree, or every declared
			// control config_required) - platformScoreFrom(nil) would send
			// the zero-value {"points":0}, a fabricated score for a run
			// that never produced one, so it is left absent instead.
			if run.Score != nil {
				score = platformScoreFrom(run.Score)
			}
			findings = projectFindings(run.Result.Findings, "job")
			marks := make(map[string]string, len(run.Result.NotEvaluable))
			for controlName, reason := range run.Result.NotEvaluable {
				marks[controlName] = reason
			}
			notEvaluable = marks
		}
		for _, pol := range run.Policies {
			var minPoints any
			if pol.MinPoints != nil {
				minPoints = *pol.MinPoints
			}
			entry := map[string]any{
				"name": pol.Name,
				// Only a real policy id is stamped, never the nil uuid the
				// derived "[Plumber default]" placeholder carries: it is not
				// a policies row (see realPolicyID).
				"id":           realPolicyID(pol),
				"enforcement":  string(pol.Enforcement),
				"min_points":   minPoints,
				"applied":      run.Applied,
				"reason":       run.Reason,
				"findings":     findings,
				"notEvaluable": notEvaluable,
			}
			// An un-applied policy keeps the "score" key present with a
			// null value (it never had the chance to evaluate anything,
			// same as findings/notEvaluable above). An applied one that
			// genuinely produced no score (row 45) omits the key entirely
			// instead: null would read as "the platform decoded an absent
			// score", which is not what happened here.
			switch {
			case !run.Applied:
				entry["score"] = nil
			case score != nil:
				entry["score"] = score
			}
			out = append(out, entry)
		}
	}
	return out
}

// partialControlEntries lists controls whose evaluation was partial —
// some inputs reachable, others not. CI gates parse this to decide
// whether to fail loud ("we never actually checked your protection
// rules") even when the run passed its gate.
func partialControlEntries(result *control.AnalysisResult) []map[string]any {
	if result == nil || result.GitHubStats == nil {
		return nil
	}
	var out []map[string]any
	if n := result.GitHubStats.BranchesProtectionDetailsUnknown; n > 0 {
		out = append(out, map[string]any{
			"control":          "branchMustBeProtected",
			"reason":           "Token lacks Administration:Read scope; force-push and code-owner-approval rules (ISSUE-505) not evaluated.",
			"affectedBranches": n,
			"remediation":      "Re-run with a token carrying Administration:Read (fine-grained PAT) or `repo` scope (classic PAT).",
		})
	}
	return out
}

// analysisJSONLegacyKeyHead is the canonical top-level key order before any
// *Result control blocks so analysis.json reads: project → CI context →
// outcome/score → findings (per-control). plumberConfig is pinned to the very
// end instead (see analysisJSONLegacyKeyTail).
var analysisJSONLegacyKeyHead = []string{
	"projectPath", "projectId", "defaultBranch",
	"ciConfigSource", "ciValid", "ciMissing", "ciErrors",
	// cliVersion, configFileSha256 and ci are the provenance keys the hosted
	// score service's verifier reads (spec 2026-10-30 section 4.1); pinned
	// next to the other run-identity fields rather than sorted into the
	// generic middle group.
	"cliVersion", "configFileSha256", "ci",
	"pipelineOriginMetrics", "pipelineImageMetrics",
	"minPoints", "minScore", "threshold", "passed", "plumberScore", "pathBlocks",
	// platformMode and policies are the platform-mode block (spec s5); both
	// are absent from every other run, so these entries change no standalone
	// report.
	"platformMode", "policies",
}

// analysisJSONLegacyKeyTail lists keys pinned to the END of the object, after
// the per-control *Result blocks and everything else. plumberConfig is bulky
// (the full parsed policy) and self-describing, so it reads best last.
var analysisJSONLegacyKeyTail = []string{"plumberConfig"}

func legacyAnalysisJSONKeyOrder(m map[string]any) []string {
	seen := make(map[string]bool, len(m))
	order := make([]string, 0, len(m))
	for _, k := range analysisJSONLegacyKeyHead {
		if _, ok := m[k]; ok {
			order = append(order, k)
			seen[k] = true
		}
	}
	// Reserve the tail keys so they skip the middle groups below and land at
	// the very end, in their declared order.
	tail := make(map[string]bool, len(analysisJSONLegacyKeyTail))
	for _, k := range analysisJSONLegacyKeyTail {
		tail[k] = true
	}
	var suffixResult []string
	for k := range m {
		if seen[k] || tail[k] {
			continue
		}
		if strings.HasSuffix(k, "Result") {
			suffixResult = append(suffixResult, k)
		}
	}
	sort.Strings(suffixResult)
	for _, k := range suffixResult {
		order = append(order, k)
		seen[k] = true
	}
	var rest []string
	for k := range m {
		if seen[k] || tail[k] {
			continue
		}
		rest = append(rest, k)
	}
	sort.Strings(rest)
	order = append(order, rest...)
	for _, k := range analysisJSONLegacyKeyTail {
		if _, ok := m[k]; ok && !seen[k] {
			order = append(order, k)
			seen[k] = true
		}
	}
	return order
}

// writeLegacyJSONValue writes the JSON encoding of v into buf, applying
// pretty-print indentation for object and array values.
func writeLegacyJSONValue(buf *bytes.Buffer, k string, v any, step string) error {
	rawVal, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%s value: %w", k, err)
	}
	if len(rawVal) == 0 || (rawVal[0] != '{' && rawVal[0] != '[') {
		buf.Write(rawVal)
		return nil
	}
	rawIndented, err := json.MarshalIndent(v, "", step)
	if err != nil {
		return fmt.Errorf("%s indentation: %w", k, err)
	}
	lines := bytes.Split(bytes.TrimSpace(rawIndented), []byte("\n"))
	if len(lines) == 1 {
		buf.Write(lines[0])
		return nil
	}
	// Opening bracket on the same line as the key; body lines indented.
	buf.Write(lines[0])
	buf.WriteByte('\n')
	for _, line := range lines[1 : len(lines)-1] {
		buf.WriteString(step)
		buf.Write(line)
		buf.WriteByte('\n')
	}
	buf.WriteString(step)
	buf.Write(lines[len(lines)-1])
	return nil
}

func marshalLegacyAnalysisJSONObject(output map[string]any) ([]byte, error) {
	keys := legacyAnalysisJSONKeyOrder(output)
	step := "  "
	var buf bytes.Buffer
	buf.WriteString("{\n")
	first := true
	for _, k := range keys {
		v, ok := output[k]
		if !ok {
			continue
		}
		if !first {
			buf.WriteString(",\n")
		}
		first = false

		keyBytes, err := json.Marshal(k)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", k, err)
		}
		buf.WriteString(step)
		buf.Write(keyBytes)
		buf.WriteString(": ")
		if err := writeLegacyJSONValue(&buf, k, v, step); err != nil {
			return nil, err
		}
	}
	buf.WriteString("\n}\n")
	return buf.Bytes(), nil
}

// ANSI color codes, set by useReportColor: empty when the report prints
// without colour.
var (
	colorReset, colorRed, colorGreen, colorYellow, colorBlue, colorCyan string
	colorGreenBright, colorOrange, colorBold, colorDim                  string
)

func severityTag(code control.ErrorCode) string {
	switch control.SeverityForCode(code) {
	case control.SeverityCritical:
		return renderSeverityBadge(control.SeverityCritical, " CRIT ")
	case control.SeverityHigh:
		return renderSeverityBadge(control.SeverityHigh, " HIGH ")
	case control.SeverityMedium:
		return renderSeverityBadge(control.SeverityMedium, " MED  ")
	case control.SeverityLow:
		return renderSeverityBadge(control.SeverityLow, " LOW  ")
	default:
		return renderSeverityBadge(control.SeverityMedium, " MED  ")
	}
}

// renderSeverityBadge renders a label as a filled severity badge in
// absolute truecolor: a fixed bright background plus a guaranteed-
// contrast ink, so it stays readable on dark, light, and beige
// terminals alike, because the badge brings its own background instead
// of depending on contrast with the terminal's. Uses truecolor rather
// than the remappable 16-color ANSI palette so themes can't mangle it.
// Shared by the controls table (highestSeverityLabel) and the
// per-finding inline tags (severityTag) so both look identical.
// See issue #170.
func renderSeverityBadge(sev control.IssueSeverity, label string) string {
	switch sev {
	case control.SeverityCritical:
		return lipgloss.NewStyle().Background(colCritical).Foreground(colInkLight).Bold(true).Render(label)
	case control.SeverityHigh:
		return lipgloss.NewStyle().Background(colHigh).Foreground(colInkDark).Bold(true).Render(label)
	case control.SeverityMedium:
		return lipgloss.NewStyle().Background(colMedium).Foreground(colInkDark).Bold(true).Render(label)
	case control.SeverityLow:
		return lipgloss.NewStyle().Background(colLow).Foreground(colInkDark).Bold(true).Render(label)
	default:
		return styleDim.Render(label)
	}
}

func highestSeverityLabel(c control.SeverityCounts, visibleWidth int) string {
	pad := func(label string) string {
		w := utf8.RuneCountInString(label)
		if w < visibleWidth {
			return label + strings.Repeat(" ", visibleWidth-w)
		}
		return label
	}
	switch {
	case c.Critical > 0:
		return renderSeverityBadge(control.SeverityCritical, pad("Critical"))
	case c.High > 0:
		return renderSeverityBadge(control.SeverityHigh, pad("High"))
	case c.Medium > 0:
		return renderSeverityBadge(control.SeverityMedium, pad("Medium"))
	case c.Low > 0:
		return renderSeverityBadge(control.SeverityLow, pad("Low"))
	default:
		return styleDim.Render(pad("-"))
	}
}

func scoreLetterColor(letter string) string {
	switch letter {
	case "A":
		return colorGreen
	case "B":
		return colorGreenBright
	case "C":
		return colorYellow
	case "D":
		return colorOrange
	default:
		return colorRed
	}
}

func scoreBar(finalPoints float64, width int) string {
	filled := int(finalPoints / 100.0 * float64(width))
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	// Truecolor (theme-independent), matching the score-letter tier
	// colors: A/B green, C yellow, D amber, E red. The unfilled track
	// uses the faint attribute, which is background-agnostic.
	var barColor lipgloss.Color
	switch {
	case finalPoints >= 71:
		barColor = colPass
	case finalPoints >= 51:
		barColor = colMedium
	case finalPoints >= 31:
		barColor = colHigh
	default:
		barColor = colCritical
	}
	full := lipgloss.NewStyle().Foreground(barColor).Render(strings.Repeat("█", filled))
	track := styleDim.Render(strings.Repeat("░", width-filled))
	return full + track
}

// jsonOutputParams bundles the non-result arguments for buildAnalysisJSONReport.
type jsonOutputParams struct {
	filePath    string
	provider    string
	includeOnly []string
	skip        []string
	// noControls mirrors conf.NoControls so the report can say plainly that
	// nothing was evaluated instead of leaving a consumer to infer it.
	noControls bool
	// forScorePush marks the payload built for the hosted score service rather
	// than the local --output file. The analyzed CI config (the merged pipeline
	// content, #443) is a local artifact for the AI pipeline and is kept out of
	// the external payload; everything else is byte-identical.
	forScorePush bool
	// capabilities is the recognized-capabilities inventory (spec 4.4), the
	// same providerPkg.CapabilitiesOf call the --pbom artifact and the
	// platform push read, so the three documents never disagree about what
	// the jobs do. Nil (not an empty slice) on GitHub and on any run that
	// recognized nothing, which is what keeps the `capabilities` key out of
	// the report rather than emitting `[]` (omitempty).
	capabilities []capability.Match
}

// noControlsSkipReason is the SkipReason stamped on every control of a
// --no-controls run, in the JSON blocks and anywhere else a skip is explained.
const noControlsSkipReason = "no controls requested (--no-controls)"

// complianceSummary bundles the computed gate values passed to outputText.
type complianceSummary struct {
	// compliance is the legacy passing-controls percentage, computed only to
	// serve the deprecated --threshold gate. It is never emitted anymore.
	compliance   float64
	controlCount int
	threshold    float64
	thresholdSet bool
	minPoints    float64
	minPointsSet bool
	minScore     string
	score        *control.PlumberScoreResult
	scoreMode    bool
	scorePoint   bool
	// noControls records that the run asked for no controls (--no-controls),
	// which is what tells the gate and the renderer apart a deliberate
	// zero-control run from a misconfiguration that evaluated nothing.
	noControls bool
	// platformMode: every local gate is inert, the platform's verdict is the
	// exit code (spec s4).
	//
	// It is platformPolicyMode, so it is already false on a --no-controls
	// run: that run takes the standalone branch and its artifacts are the
	// standalone ones. Every writer may therefore read this field alone.
	platformMode bool
}

// pointsGateActive reports whether the points gate applies: either it was set
// explicitly, or nothing was set at all (the default gate is min-points 100).
// When only --min-score is given, the letter alone gates.
func (s complianceSummary) pointsGateActive() bool {
	return s.minPointsSet || s.minScore == ""
}

// gateErr returns nil when the active gate passes, or the exit-code-1 error
// describing the failure. The deprecated --threshold gate wins when supplied;
// otherwise the Plumber Score gates the run.
func (s complianceSummary) gateErr() error {
	// --no-controls asked for exactly this: nothing evaluated. Every gate
	// below reads something the run deliberately did not produce (the
	// passing-controls percentage, the score), so all of them are inert,
	// the deprecated --threshold included. This check must stay first: a CI
	// template that sets --threshold or --min-points globally must not turn
	// a deliberate artifact-only run into a failure. The zero-control
	// fail-closed further down exists to catch a run that MEANT to check
	// something and checked nothing, which is not this.
	if s.noControls {
		return nil
	}
	if s.platformMode {
		return nil
	}
	if s.thresholdSet {
		if s.compliance < s.threshold {
			return &ComplianceError{Compliance: s.compliance, Threshold: s.threshold}
		}
		return nil
	}
	// Zero controls evaluated: zero findings score 100 pts, but nothing was
	// checked, so fail closed. This is the ONLY nothing-scoreable case that
	// fails: a provider-mismatched or empty .plumber.yaml, a skip-all
	// filter, and — on GitLab, whose ComputeCompliance zeroes the control
	// count on a missing/invalid CI — a CI-less project. On GitHub a repo
	// with no (or unparseable) workflows keeps its control count and PASSES
	// on a clean score: the pre-0.4.0 behavior, restored on purpose so
	// fleet scanners (plumber radar) don't fail on CI-less repositories.
	if s.controlCount == 0 {
		return &ScoreGateError{NoControls: true}
	}
	if s.score == nil {
		return nil
	}
	if s.minScore != "" && control.ScoreLetterRank(s.score.Score) < control.ScoreLetterRank(s.minScore) {
		return &ScoreGateError{Letter: s.score.Score, MinLetter: s.minScore, Points: s.score.FinalPoints}
	}
	if s.pointsGateActive() && s.score.FinalPoints < s.minPoints {
		return &ScoreGateError{Points: s.score.FinalPoints, MinPoints: s.minPoints, PointsGate: true, Letter: s.score.Score}
	}
	return nil
}

// passed reports whether the active gate is met. It is the value written to
// the JSON `passed` field and shown by the MR comment and job summaries.
func (s complianceSummary) passed() bool {
	return s.gateErr() == nil
}

// gateLine renders the active gate and its outcome as one human-readable
// sentence fragment, e.g. "score A — 100.0/100 pts, required ≥ 100 pts".
func (s complianceSummary) gateLine() string {
	// Same precedence as gateErr: --no-controls makes every gate inert, the
	// deprecated --threshold included, so the line must not describe a
	// threshold that did not run. Reversed, `--no-controls --threshold 100`
	// renders "PASSED (0.0% of controls passing, deprecated threshold 100%)".
	if s.noControls {
		return "no controls requested, nothing to score"
	}
	if s.platformMode {
		return "enforcement comes from the platform's policies"
	}
	if s.thresholdSet {
		return fmt.Sprintf("%.1f%% of controls passing, deprecated threshold %.0f%%", s.compliance, s.threshold)
	}
	if s.controlCount == 0 {
		return "no controls evaluated, nothing to score"
	}
	// controlCount alone is not proof that anything real was checked: on
	// GitHub it counts enabled controls whether or not their lane ever fed
	// them, so a run whose enabled controls are all config_required carries
	// a nonzero controlCount and a nil score. Say so in the same words as
	// the zero-controlCount case above, rather than leaving the gate line
	// blank (platform decision row 45).
	if s.score == nil {
		return "no control was evaluated, nothing to score"
	}
	requirements := []string{}
	if s.pointsGateActive() {
		requirements = append(requirements, fmt.Sprintf("≥ %.0f pts", s.minPoints))
	}
	if s.minScore != "" {
		requirements = append(requirements, fmt.Sprintf("≥ %s", s.minScore))
	}
	return fmt.Sprintf("score %s — %.1f/100 pts, required %s", s.score.Score, s.score.FinalPoints, strings.Join(requirements, " and "))
}

// controlSummary holds summary data for a control
type controlSummary struct {
	name       string
	issues     int
	skipped    bool
	codes      []string
	bySeverity control.SeverityCounts // tallies from actual findings (C/H/M/L)
}

func uniqueSortedIssueCodeStrings(codes []control.ErrorCode) []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range codes {
		s := string(c)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// compareSeverityWorstFirst compares severity tallies for "which is worse".
// Returns negative if a is worse than b, positive if a is better, zero if equal.
func compareSeverityWorstFirst(a, b control.SeverityCounts) int {
	if a.Critical != b.Critical {
		if a.Critical > b.Critical {
			return -1
		}
		return 1
	}
	if a.High != b.High {
		if a.High > b.High {
			return -1
		}
		return 1
	}
	if a.Medium != b.Medium {
		if a.Medium > b.Medium {
			return -1
		}
		return 1
	}
	if a.Low != b.Low {
		if a.Low > b.Low {
			return -1
		}
		return 1
	}
	return 0
}

func sortControlSummariesForIssuesTable(s []controlSummary) {
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if cmp := compareSeverityWorstFirst(a.bySeverity, b.bySeverity); cmp != 0 {
			return cmp < 0
		}
		if a.issues != b.issues {
			return a.issues > b.issues
		}
		return a.name < b.name
	})
}

// printBanner renders the Plumber wordmark followed by the
// tagline and community link.
func printBanner() {
	fmt.Println()
	for _, line := range renderBanner(detectTermCaps()) {
		fmt.Println(line)
	}
	fmt.Printf("  %s  %s\n",
		styleTitle.Render("CI/CD Security Scanner"),
		styleMuted.Render("v"+Version),
	)
	fmt.Printf("  %s %s\n\n",
		styleMuted.Render("Share your feedback:"),
		styleAccent.Render("https://getplumber.io/discord"),
	)
}

// printCIErrors prints just the CI-configuration errors, without the
// "no controls could be evaluated" headline. Used on a --no-controls run,
// where zero controls is the request but an unparseable CI config still
// has to be explained: it is why the inventory came out empty.
func printCIErrors(result *control.AnalysisResult) {
	fmt.Printf(fmtIndentLine, styleError.Render("CI configuration errors:"))
	bullet := styleError.Render("•")
	for _, e := range result.CiErrors {
		fmt.Printf("    %s %s\n", bullet, sanitizeTerminal(e))
	}
	fmt.Println()
}

// printNoControlsWarning prints the warning block shown when zero controls
// could be evaluated (CI missing, invalid, or data collection failure).
func printNoControlsWarning(result *control.AnalysisResult) {
	fmt.Printf(fmtIndentLine, styleError.Render("⚠ WARNING: No controls could be evaluated!"))
	if len(result.CiErrors) > 0 {
		fmt.Printf(fmtIndentLine, styleError.Render("CI configuration errors:"))
		bullet := styleError.Render("•")
		for _, e := range result.CiErrors {
			fmt.Printf("    %s %s\n", bullet, sanitizeTerminal(e))
		}
		fmt.Println()
		return
	}
	if result.CiMissing {
		fmt.Printf(fmtIndentPara, styleDim.Render("CI configuration file is missing from the project."))
		return
	}
	fmt.Printf(fmtIndentLine, styleDim.Render("Data collection failed: no checks could run."))
	fmt.Printf(fmtIndentPara, styleDim.Render("Re-run with --verbose for details."))
}

// findingsToItems converts a slice of OPA findings into the parallel
// (codes, items) slices used by the table and group renderers. v4 is
// scoreProfileV4(score) read at the call site: when true, every item also
// carries the contextual severity, role line, path ids and role on each of
// those paths control/explain.go derives from paths
// (control.ContextualSeverity, control.FindingLine, control.PathIDsFor,
// control.RoleOnPath). Under v3 (v4 false) these
// fields stay at their zero value and the rest of this function is
// unchanged, so a v3 run renders byte-identical to before this.
//
// sit is the run's situation (result.Situation), read only for its job
// facts' Inert reason (control.JobSituation.Inert, MarkInert): a finding
// naming a job that cannot run at all carries why right onto the item.
// nil (no situation, or a job-less finding) leaves Inert empty.
func findingsToItems(findings []opaengine.Finding, paths []control.AttackPath, v4 bool, defaultBranch string, sit *control.Situation) ([]control.ErrorCode, []detailedFinding) {
	codes := make([]control.ErrorCode, 0, len(findings))
	items := make([]detailedFinding, 0, len(findings))
	for _, f := range findings {
		code := control.ErrorCode(f.Code)
		codes = append(codes, code)
		item := detailedFinding{
			Code:        code,
			Message:     f.Message,
			DocURL:      code.DocURL(),
			Location:    formatFindingLocation(f),
			Job:         f.Job,
			File:        f.File,
			DetailLines: detailLinesFromFinding(f),
			Dismissed:   f.Dismissed,
			Inert:       inertReasonFor(sit, f.Job),
		}
		item.GateNote, _ = f.Data["gateNote"].(string)
		item.EventPolicyNote, _ = f.Data["eventPolicyNote"].(string)
		if v4 {
			item.ContextualSeverity = string(control.ContextualSeverity(f, paths, defaultBranch))
			item.Role = control.FindingLine(f, paths)
			item.PathIDs = control.PathIDsFor(f, paths)
			for _, p := range paths {
				if !slices.Contains(item.PathIDs, p.ID) {
					continue
				}
				if item.RoleOnPath == nil {
					item.RoleOnPath = map[string]string{}
				}
				item.RoleOnPath[p.ID] = control.RoleOnPath(f, p)
			}
		}
		items = append(items, item)
	}
	return codes, items
}

// inertReasonFor looks up job's Inert reason in sit, "" when sit is nil,
// job is empty (a job-less finding) or the job carries no reason (it can
// run, or the situation never heard of it).
func inertReasonFor(sit *control.Situation, job string) string {
	if sit == nil || job == "" {
		return ""
	}
	return sit.Jobs[job].Inert
}

// scoreBreakdownWidths are inner text widths (padding applied after; borders use w+2 dashes per column).
const (
	sbWCode = 11
	sbWSev  = 10
	sbWCnt  = 5
	sbWWgt  = 6
	sbWCap  = 5
	sbWLoss = 8
)

func padRunesRight(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n >= w {
		return s
	}
	return s + strings.Repeat(" ", w-n)
}

func padRunesLeft(s string, w int) string {
	n := utf8.RuneCountInString(s)
	if n >= w {
		return s
	}
	return strings.Repeat(" ", w-n) + s
}

func scoreBreakdownBorderTop() string {
	parts := []int{sbWCode, sbWSev, sbWCnt, sbWWgt, sbWCap, sbWLoss}
	var segs []string
	for _, w := range parts {
		segs = append(segs, strings.Repeat("─", w+2))
	}
	return "┌" + strings.Join(segs, "┬") + "┐"
}

func scoreBreakdownBorderMid() string {
	parts := []int{sbWCode, sbWSev, sbWCnt, sbWWgt, sbWCap, sbWLoss}
	var segs []string
	for _, w := range parts {
		segs = append(segs, strings.Repeat("─", w+2))
	}
	return "├" + strings.Join(segs, "┼") + "┤"
}

func scoreBreakdownBorderMidFooter() string {
	parts := []int{sbWCode, sbWSev, sbWCnt, sbWWgt, sbWCap, sbWLoss}
	var segs []string
	for _, w := range parts {
		segs = append(segs, strings.Repeat("─", w+2))
	}
	// Merge the first five columns into a single "Total loss" cell, leaving the Loss column.
	return "├" + strings.Join(segs[:5], "┴") + "┼" + segs[5] + "┤"
}

func scoreBreakdownBorderBottom() string {
	parts := []int{sbWCode, sbWSev, sbWCnt, sbWWgt, sbWCap, sbWLoss}
	var segs []string
	for _, w := range parts {
		segs = append(segs, strings.Repeat("─", w+2))
	}
	return "└" + strings.Join(segs, "┴") + "┘"
}

func scoreBreakdownSevColor(sev control.IssueSeverity) string {
	switch sev {
	case control.SeverityCritical:
		return colorRed
	case control.SeverityHigh:
		return colorYellow
	case control.SeverityMedium:
		return colorCyan
	default:
		return colorBlue
	}
}

// printCodeLossTable renders the per-code breakdown table and returns the total
// loss so the caller can print the summary line.
func printCodeLossTable(losses []control.CodeLoss) float64 {
	fmt.Printf(fmtIndentColored, colorDim, scoreBreakdownBorderTop(), colorReset)
	fmt.Printf("  %s│ %s │ %s │ %s │ %s │ %s │ %s │%s\n", colorDim,
		padRunesRight("Code", sbWCode),
		padRunesRight("Severity", sbWSev),
		padRunesLeft("Count", sbWCnt),
		padRunesLeft("Weight", sbWWgt),
		padRunesLeft("Cap", sbWCap),
		padRunesLeft("Loss", sbWLoss),
		colorReset)
	fmt.Printf(fmtIndentColored, colorDim, scoreBreakdownBorderMid(), colorReset)

	var totalLoss float64
	for _, l := range losses {
		capPlain := "inf"
		if l.Severity != control.SeverityCritical {
			capPlain = fmt.Sprintf("%.0f", l.Cap)
		}
		sc := scoreBreakdownSevColor(l.Severity)
		fmt.Printf("  %s│ %s%s%s │ %s%s%s │ %s%s%s │ %s%s%s │ %s%s%s │ %s%s%s │%s\n", colorDim,
			colorDim, padRunesRight(string(l.Code), sbWCode), colorReset,
			sc, padRunesRight(string(l.Severity), sbWSev), colorReset,
			colorDim, padRunesLeft(fmt.Sprintf("%d", l.Count), sbWCnt), colorReset,
			colorDim, padRunesLeft(fmt.Sprintf("%.0f", l.Weight), sbWWgt), colorReset,
			colorDim, padRunesLeft(capPlain, sbWCap), colorReset,
			colorRed, padRunesLeft(fmt.Sprintf("-%.1f", l.CappedLoss), sbWLoss), colorReset,
			colorReset)
		totalLoss += l.CappedLoss
	}

	fmt.Printf(fmtIndentColored, colorDim, scoreBreakdownBorderMidFooter(), colorReset)
	// Merge the first five columns for the Total row.
	mergedW := sbWCode + 3 + sbWSev + 3 + sbWCnt + 3 + sbWWgt + 3 + sbWCap
	tl := "Total loss"
	tlPad := mergedW - utf8.RuneCountInString(tl)
	if tlPad < 0 {
		tlPad = 0
	}
	leftCell := colorBold + tl + colorReset + strings.Repeat(" ", tlPad)
	fmt.Printf("  %s│ %s │ %s%s%s │%s\n", colorDim,
		leftCell,
		colorRed, padRunesLeft(fmt.Sprintf("-%.1f", totalLoss), sbWLoss), colorReset,
		colorReset)
	fmt.Printf(fmtIndentColored, colorDim, scoreBreakdownBorderBottom(), colorReset)
	fmt.Println()
	return totalLoss
}

func printScoreBreakdown(score *control.PlumberScoreResult) {
	printSectionHeader("Points breakdown (beta)")
	fmt.Println()
	fmt.Printf("  %sProfile:%s %s\n\n", colorDim, colorReset, score.ProfileID)

	fmt.Printf("  Base points: %s100%s\n", colorGreen, colorReset)
	if len(score.CodeLosses) > 0 {
		totalLoss := printCodeLossTable(score.CodeLosses)
		fmt.Printf("  Total loss:  %s-%.1f%s\n", colorRed, totalLoss, colorReset)
	}
	fmt.Printf("  Raw points:  %.1f\n", score.RawPoints)

	if score.CriticalMalusApplied {
		fmt.Printf("  %sCritical malus: final points capped at %.0f%s\n", colorRed, score.CriticalMalusMax, colorReset)
	}
	gc := scoreLetterColor(score.Score)
	fmt.Printf("  %sFinal points:%s %s%s%.1f / 100%s\n", colorBold, colorReset, colorBold, gc, score.FinalPoints, colorReset)
	fmt.Printf("  %sScore:%s       %s%s%s%s\n", colorBold, colorReset, gc, colorBold, score.Score, colorReset)
	fmt.Println()
	fmt.Printf("  %sLetter score (from points):%s  %sA%s >=90  %s│%s  %sB%s >=71  %s│%s  %sC%s >=51  %s│%s  %sD%s >=31  %s│%s  %sE%s <31\n",
		colorDim, colorReset,
		colorGreen, colorReset, colorDim, colorReset,
		colorGreenBright, colorReset, colorDim, colorReset,
		colorYellow, colorReset, colorDim, colorReset,
		colorOrange, colorReset, colorDim, colorReset,
		colorRed, colorReset)
	fmt.Println()
}

func printSectionHeader(name string) {
	printStatusSectionHeader(name, "", "")
}

// printStatusSectionHeader prints the section band with an optional
// status glyph and color, so the three control buckets read their state
// at a glance (✓ green / • dim / ✗ red) instead of three identical bold
// lines. The glyph echoes the per-item markers used inside the section;
// the rules stay neutral dim so the one red title in the output is what
// pulls the eye. Empty glyph/color renders the neutral band (Summary,
// Points breakdown).
func printStatusSectionHeader(name, glyph, color string) {
	line := strings.Repeat("─", 20)
	fmt.Printf(fmtColored, colorDim, line, colorReset)
	if glyph == "" {
		fmt.Printf(fmtColored, colorBold, name, colorReset)
	} else {
		fmt.Printf("%s%s%s %s%s%s\n", color, glyph, colorReset, colorBold+color, name, colorReset)
	}
	fmt.Printf(fmtColored, colorDim, line, colorReset)
}

// scoreLetterBadgeLines returns 5 pre-colored lines drawing a double-bordered badge
// around the letter score (A–E), e.g.
//
//	╔═══════╗
//	║       ║
//	║   E   ║
//	║       ║
//	╚═══════╝
//
// The whole badge (borders + letter) is rendered in bold, using the letter's
// tier color so it reads as a single coherent visual token.
// printSummaryScoreBanner renders the Plumber letter score in a
// modernised two-column layout: a large grade badge on the left, and
// a side panel on the right with points, progress bar, meaning text,
// severity chips, and any Critical malus warning.
// printNoControlsSummary replaces the score banner on a --no-controls run.
//
// Simply omitting the banner is not enough: an output with no score in it
// reads as a rendering glitch, and leaves the reader to guess whether
// nothing was found or nothing was checked. Those are opposite conclusions,
// so the run says which one it is, in the place the grade would have been.
func printNoControlsSummary() {
	sep := styleRule.Render(strings.Repeat("─", hrWidth))
	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println(" " + styleMuted.Render("Plumber Score"))
	fmt.Println()
	fmt.Printf(" %s\n", styleFail.Render("No control was run (--no-controls)"))
	fmt.Printf(" %s\n", styleFail.Render("No Plumber Score: nothing was evaluated, so this run makes no claim"))
	fmt.Printf(" %s\n", styleFail.Render("about the pipeline."))
	fmt.Printf(" %s\n", styleMuted.Render("The artifacts it wrote contain the collected inventory only."))
	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println()
}

// printScoreWithheld prints the "Plumber Score" section when no grade can
// be shown: a rule, the muted section title, the headline in the fail
// style and a muted hint on what to do next, framed by blank lines.
func printScoreWithheld(headline, hint string) {
	sep := styleRule.Render(strings.Repeat("─", hrWidth))
	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println(" " + styleMuted.Render("Plumber Score"))
	fmt.Println()
	fmt.Printf(" %s\n", styleFail.Render(headline))
	fmt.Printf(" %s\n", styleMuted.Render(hint))
	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println()
}

// scoreWithheld reports whether the run shows no score at all: score mode
// is off (--no-controls), collection degraded, or nothing was evaluated
// (a nil score). It is the banner's one condition, and every block that
// states the score in other words (the scoring-v4 Situation, attack paths
// and Points) reads it too, so none of them can show what the banner
// withholds.
func scoreWithheld(score *control.PlumberScoreResult, scoreMode, degraded bool) bool {
	return !scoreMode || degraded || score == nil
}

func printSummaryScoreBanner(score *control.PlumberScoreResult, scoreMode, degraded bool) {
	if scoreWithheld(score, scoreMode, degraded) {
		printScoreWithheldNotice(scoreMode, degraded)
		return
	}
	printScoreBadge(score)
}

// printScoreWithheldNotice says why printSummaryScoreBanner shows no score:
// nothing under --no-controls (the header already says so), the degraded
// notice, or the nothing-evaluated one.
func printScoreWithheldNotice(scoreMode, degraded bool) {
	if !scoreMode {
		return
	}

	// When data collection was degraded the score ran on incomplete data, so
	// the letter grade would be meaningless (an empty pipeline reads as a clean
	// A). Withhold the badge and say so plainly (#220).
	//
	// Checked before the generic nil-score case below, and not because a
	// degraded run has a nil score: a content control that reports a
	// finding still fails (StatusFor returns StatusFailed on findingCount
	// alone, before it ever looks at the degraded reasons), so
	// EvaluatedControlCount, and the score with it, can be nonzero on a
	// degraded run. The ordering matters anyway, because degraded has its
	// own accurate wording ("collection failed"), not the generic "nothing
	// was checked" one below (review finding 6c38fbc735473281, platform
	// decision row 45).
	if degraded {
		printScoreWithheld(
			"Score withheld — analysis ran on incomplete data",
			"Resolve the data-collection warnings above, then re-run for a grade.",
		)
		return
	}

	// A nil score here is never the --no-controls case (scoreMode is false
	// then, caught above) and never the degraded case (caught above): it
	// means score mode was on, collection was not degraded, but nothing was
	// actually evaluated, e.g. every enabled control turned out
	// config_required. Zero findings over that empty set would otherwise
	// deduction-score a perfect 100/A, which reads as a clean pass rather
	// than as nothing having been checked. Say so in the same withheld
	// wording family as the degraded case above (platform decision row 45).
	printScoreWithheld(
		"Score withheld: no control was evaluated",
		"Nothing was checked, so this run makes no claim about the pipeline.",
	)
}

// printScoreBadge prints the shown score: the block-letter badge, the
// points, the bar and the severity chips.
func printScoreBadge(score *control.PlumberScoreResult) {
	letterColor := scoreLetterLipglossColor(score.Score)

	// Block-letter badge, six lines tall, the banner's lettering.
	badge := scoreLetterASCIIArt(score.Score)

	letterStyle := lipgloss.NewStyle().Foreground(letterColor).Bold(true)
	pointsLine := letterStyle.Render(fmt.Sprintf("%.0f / 100 pts", score.FinalPoints))
	bar := scoreBar(score.FinalPoints, 28)
	meaning := ""
	if m := control.ScoreLetterMeaningFor(score.ProfileID, score.Score, score.CriticalPaths); m != "" {
		meaning = styleMuted.Render(m)
	}
	chips := fmt.Sprintf("%s   %s   %s   %s",
		severityChip("critical", "Critical", score.Counts.Critical),
		severityChip("high", "High", score.Counts.High),
		severityChip("medium", "Medium", score.Counts.Medium),
		severityChip("low", "Low", score.Counts.Low))

	// Six-line side panel matching the block-letter badge height:
	// blank line, points, bar, meaning, blank, chips.
	side := lipgloss.JoinVertical(lipgloss.Left,
		"",
		pointsLine,
		bar,
		meaning,
		"",
		chips,
	)
	// lipgloss.JoinHorizontal vertically centers the two blocks; the
	// side panel gets a small left gutter.
	body := lipgloss.JoinHorizontal(lipgloss.Center,
		badge,
		lipgloss.NewStyle().PaddingLeft(2).Render(side),
	)

	sep := styleRule.Render(strings.Repeat("─", hrWidth))

	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println(" " + styleMuted.Render("Plumber Score"))
	fmt.Println()
	fmt.Println(indentBlock(body, " "))

	if score.CriticalMalusApplied {
		// Under scoring-v4 the cap follows a Critical attack path, not a
		// Critical issue, so the line says so; v3 keeps its wording.
		remains := "any Critical remains"
		if score.ProfileID == control.PlumberScoreProfileIDV4 {
			remains = "a Critical attack path remains"
		}
		fmt.Println()
		fmt.Printf(" %s  %s\n",
			styleFail.Render("▲ Critical malus applied"),
			styleMuted.Render(fmt.Sprintf("(final points capped at %.0f while %s)", score.CriticalMalusMax, remains)))
	}

	fmt.Println()
	fmt.Println(" " + sep)
	fmt.Println()
}

// severityChip renders a single severity count as an emoji + label +
// colored count, used by the modern score banner.
func severityChip(sev, label string, n int) string {
	countStyle := lipgloss.NewStyle().Foreground(severityColor(sev)).Bold(true)
	return severityIcon(sev) + " " + styleMuted.Render(label) + " " + countStyle.Render(fmt.Sprintf("%d", n))
}

// issueTableCells returns the (codes, severity, count) cell strings for one
// issues-table row. Skipped controls and controls with no severity data show
// placeholder dashes.
func issueTableCells(ctrl controlSummary) (codesStr, sevLabel, issueStr string) {
	if ctrl.skipped {
		return "-", highestSeverityLabel(control.SeverityCounts{}, 10), "-"
	}
	noSev := ctrl.bySeverity.Critical+ctrl.bySeverity.High+ctrl.bySeverity.Medium+ctrl.bySeverity.Low == 0
	sev := ctrl.bySeverity
	if noSev {
		sev = control.SeverityCounts{}
	}
	return strings.Join(ctrl.codes, ", "), highestSeverityLabel(sev, 10), fmt.Sprintf("%d", ctrl.issues)
}

func printIssuesTable(controls []controlSummary) {
	var rows []controlSummary
	for _, c := range controls {
		if c.issues > 0 {
			rows = append(rows, c)
		}
	}

	fmt.Printf(fmtIndentLine, styleTitle.Render("Controls"))
	if len(rows) == 0 {
		fmt.Printf(fmtIndentLine, styleDim.Render("(none with findings)"))
		return
	}

	sortControlSummariesForIssuesTable(rows)

	tbl := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(styleAccent).
		Headers("Control", "Codes", "Severity", "#").
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == table.HeaderRow {
				return styleHeader
			}
			if col == 3 && row >= 0 && row < len(rows) && rows[row].issues > 0 {
				return styleCell.Inherit(styleError)
			}
			return styleCell
		})

	for _, ctrl := range rows {
		codesStr, sevLabel, issueStr := issueTableCells(ctrl)
		tbl.Row(ctrl.name, codesStr, sevLabel, issueStr)
	}

	fmt.Println(indentBlock(tbl.String(), "  "))
	fmt.Printf(fmtIndentLine, styleDim.Render("↳ docs: https://getplumber.io/docs/cli/issues/<code>"))
}

// indentBlock prefixes every line of s with prefix. Used because
// lipgloss tables render flush-left and we want a little left margin.
func indentBlock(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}

// equalIgnoringScheme reports whether two base URLs name the same GitLab
// instance, treating the scheme (http vs https) and a trailing slash as
// transport detail rather than identity. Empty strings never match: an
// absent remote must not equal an absent URL.
func equalIgnoringScheme(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSuffix(strings.TrimSpace(s), "/")
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		return s
	}
	na, nb := norm(a), norm(b)
	return na != "" && na == nb
}
