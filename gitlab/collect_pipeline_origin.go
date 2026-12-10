package gitlab

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/utils"
	gover "github.com/hashicorp/go-version"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
)

const DataCollectionTypeGitlabPipelineOriginVersion = "0.2.0"

const (
	// Gitlab types
	glOriginComponent = "component"
	glOriginLocal     = "local"
	glOriginProject   = "file"
	glOriginRemote    = "remote"
	glOriginTemplate  = "template"

	// Our types
	originHardcoded = "hardcoded"
	originComponent = "component"
	originLocal     = "local"
	originProject   = "project"
	originRemote    = "remote"
	originTemplate  = "template"

	glComponentVersionSeparator = "@"
	plumberLatestTag            = "latest"
	glTildeLatestTag            = "~latest"
	gitHeadRef                  = "HEAD"

	mainBranch   = "main"
	masterBranch = "master"
)

////////////////////////////
// DataCollection results //
////////////////////////////

type GitlabPipelineOriginDataCollection struct{}

type GitlabPipelineOriginMetrics struct {

	// Data metrics: jobs
	JobTotal     uint `json:"jobTotal"`
	JobHardcoded uint `json:"jobHardcoded"`

	// Data metrics: origin
	OriginTotal         uint `json:"originTotal"`
	OriginComponent     uint `json:"originComponent"`
	OriginLocal         uint `json:"originLocal"`
	OriginProject       uint `json:"originProject"`
	OriginRemote        uint `json:"originRemote"`
	OriginTemplate      uint `json:"originTemplate"`
	OriginGitLabCatalog uint `json:"originGitLabCatalog"`
	OriginOutdated      uint `json:"originOutdated"`
}

type GitlabPipelineOriginData struct {

	// Gitlab CI configuration
	Conf           *GitlabCIConf
	ConfString     string
	MergedConf     *GitlabCIConf
	MergedResponse *MergedCIConfResponse
	CiValid        bool
	CiMissing      bool
	CiErrors       []string // Specific CI config errors for output
	IncludesFailed []string // include locations whose fetch failed (jobs dropped from analysis, #220)
	// RefProbesFailed names the includes whose tag-vs-branch ambiguity probe
	// could not be completed.
	//
	// The probe is fail-safe by design: only a CONFIRMED tag-and-branch
	// double hit sets RefIsAmbiguous, so a probe that errors leaves the flag
	// false. That is the right default for the flag and the wrong answer for
	// the report, because false reads as "this ref is unambiguous" - a pass
	// the run has no evidence for. Recording the failures lets the caller
	// mark the control not_evaluable instead of certifying a ref it never
	// managed to look up.
	RefProbesFailed []string
	// ObservationsMissing names the includes a host served WITHOUT the facts
	// about them: which jobs the include contributed, whether its ref
	// resolves upstream as both a tag and a branch.
	//
	// It is not a failure, which is why it is recorded apart from the two
	// lists above. Nothing was attempted and nothing went wrong: the host
	// serving this run's configuration had not collected those facts yet,
	// and a pipeline job holding no credential for the include's source
	// project cannot collect them either. The controls that read them
	// abstain, and the reason they carry says where the gap is - so an
	// operator looks at what the host has collected rather than at a token
	// that was never the problem.
	ObservationsMissing []string
	// VersionLookupsFailed names the includes whose LATEST upstream version
	// could not be looked up - the component catalogue query, or the tag
	// listing on a versioned project include.
	//
	// Same shape of hazard as RefProbesFailed and the same reason for
	// recording it. A failed lookup leaves Current empty, and the
	// up-to-date rule requires a non-empty Current, so the include is
	// silently skipped and the control reports a clean pass over includes it
	// never compared against anything. These queries hit the include's
	// SOURCE project, so they are among the first to fail for a token scoped
	// to the analyzed project.
	VersionLookupsFailed []string
	// VersionObservationsMissing names the includes' SOURCE projects whose
	// version fact - the component catalogue listing, or the tag listing on
	// a versioned project include - the platform did not serve for this
	// run.
	//
	// Distinct from VersionLookupsFailed: that list is a check this run
	// ATTEMPTED and could not complete. This one names a fact nobody asked
	// for, because in platform mode the query hits the include's SOURCE
	// project and a pipeline job holding only its own project's credentials
	// cannot make it - so it is never attempted, and nothing failed. The
	// two send an operator to different places, which is why they are kept
	// apart rather than folded into one "we don't know" list.
	VersionObservationsMissing []string
	// RawConfigUnavailable records that the project's own UNMERGED CI file
	// could not be read, while the merged pipeline was obtained anyway.
	//
	// Two controls read the pre-merge document by design, and both fail
	// SILENTLY without it: the hardcoded-job map comes up empty, so every
	// job reads as contributed by an include, and the local-variable
	// comparison has nothing to compare. Neither produces a finding, so
	// both would report a clean pass over a document nobody read.
	RawConfigUnavailable bool
	LimitedAnalysis      bool

	// Origins and jobs data
	Origins []GitlabPipelineOriginDataFull

	// CI conf content
	JobMap              map[string]*GitlabPipelineJobData
	JobExtendsMap       map[string][]string
	JobHardcodedMap     map[string]bool
	JobHardcodedContent map[string]interface{}
}

type GitlabPipelineOriginDataFull struct {
	// Origin data generic and specific
	GitlabPipelineOriginDataGeneric
	GitlabPipelineOriginDataProjectSpecific
}

type GitlabPipelineOriginDataGeneric struct {
	OriginType          string                           `json:"originType"`
	FromPlumber         bool                             `json:"fromPlumber"`
	FromGitlabCatalog   bool                             `json:"fromGitlabCatalog"`
	PlumberOrigin       GitlabPipelineJobPlumberOrigin   `json:"plumberOrigin"`
	GitlabIncludeOrigin IncludeOriginWithoutRef          `json:"gitlabIncludeOrigin"`
	GitlabComponent     GitlabPipelineJobGitlabComponent `json:"gitlabComponent"`
	OriginHash          uint64                           `json:"originHash"`
}

// GitlabPipelineJobPlumberOrigin represents a Plumber template origin
type GitlabPipelineJobPlumberOrigin struct {
	ID            uint   `json:"id"`
	Path          string `json:"path"`
	LatestVersion string `json:"latestVersion"`
}

type GitlabPipelineOriginDataProjectSpecific struct {
	// Data specific to this project
	Version  string `json:"version"`
	UpToDate bool   `json:"upToDate"`
	Nested   bool   `json:"nested"`
	// RefIsAmbiguous: the pinned Version resolves upstream as both a
	// tag and a branch (ref-confusion, ISSUE-402). Set by the origin
	// collector's tag+branch probe; false unless both are confirmed.
	RefIsAmbiguous bool `json:"refIsAmbiguous"`

	// Job related data
	Jobs []GitlabPipelineJobData `json:"jobs"`
}

type GitlabPipelineJobData struct {
	Name         string   `json:"name"`
	Extends      []string `json:"extends"`
	Lines        int      `json:"lines"`
	IsHardcoded  bool     `json:"isHardcoded"`
	IsOverridden bool     `json:"isOverridden"`
}

// GitlabPipelineJobGitlabComponent represents a GitLab component
type GitlabPipelineJobGitlabComponent struct {
	RepoFullPath           string `json:"repoFullPath"`
	RepoWebPath            string `json:"repoWebPath"`
	RepoName               string `json:"repoName"`
	ComponentName          string `json:"componentName"`
	ComponentLatestVersion string `json:"componentLatestVersion"`
	ComponentIncludePath   string `json:"componentIncludePath"`
}

//////////////////////////////
// DataCollection functions //
//////////////////////////////

// ParseGitlabComponentPath parses a GitLab component path to extract:
// 1. The instance (if any)
// 2. The clean path without instance prefix
// 3. The version (if any)
func ParseGitlabComponentPath(path string, instanceURL string) (string, string, string) {
	// Get GitLab server name from instanceURL
	gitlabServerName := strings.TrimPrefix(instanceURL, "https://")
	gitlabServerName = strings.TrimPrefix(gitlabServerName, "http://")

	// Initialize the results
	instance := ""
	cleanPath := path
	version := ""

	// Check if the path starts with one of the known prefixes
	if strings.HasPrefix(path, gitlabServerName+"/") {
		instance = gitlabServerName
		cleanPath = strings.TrimPrefix(path, gitlabServerName+"/")
	} else if strings.HasPrefix(path, "$CI_SERVER_FQDN/") {
		instance = "$CI_SERVER_FQDN"
		cleanPath = strings.TrimPrefix(path, "$CI_SERVER_FQDN/")
	} else if strings.HasPrefix(path, "$CI_SERVER_HOST/") {
		instance = "$CI_SERVER_HOST"
		cleanPath = strings.TrimPrefix(path, "$CI_SERVER_HOST/")
	} else if strings.HasPrefix(path, "$CI_SERVER_URL/") {
		instance = "$CI_SERVER_URL"
		cleanPath = strings.TrimPrefix(path, "$CI_SERVER_URL/")
	}

	// Extract version if present
	componentSplit := strings.Split(cleanPath, glComponentVersionSeparator)
	if len(componentSplit) > 1 {
		cleanPath = componentSplit[0]
		version = componentSplit[1]
	}

	return instance, cleanPath, version
}

// Predefined GitLab project-path variables we can resolve from the scanned
// project's full path. Each pattern ends on a word boundary (\b) so a longer
// variable that merely shares a prefix is left untouched instead of being
// corrupted: without the boundary, replacing $CI_PROJECT_PATH inside
// $CI_PROJECT_PATH_SLUG would yield "<path>_SLUG", and $CI_PROJECT_NAMESPACE
// inside $CI_PROJECT_NAMESPACE_ID would yield "<namespace>_ID". Because each
// pattern is anchored on the full variable name plus a boundary, ordering no
// longer matters for correctness.
var (
	reCIProjectRootNamespace = regexp.MustCompile(`\$CI_PROJECT_ROOT_NAMESPACE\b`)
	reCIProjectNamespace     = regexp.MustCompile(`\$CI_PROJECT_NAMESPACE\b`)
	reCIProjectPath          = regexp.MustCompile(`\$CI_PROJECT_PATH\b`)
	reCIProjectName          = regexp.MustCompile(`\$CI_PROJECT_NAME\b`)
)

// resolvePredefinedProjectVars substitutes the predefined GitLab CI project
// variables that can appear in a component/include path with their values for
// the scanned project. GitLab resolves these server-side before fetching the
// component, so the main-loop origin hash is built from the resolved path; we
// must resolve them the same way here or the include's inputs-map hash will not
// match, the inputs are dropped, and an overridden component job is misreported
// as hardcoded (ISSUE-401, #286).
func resolvePredefinedProjectVars(path, projectPath string) string {
	if projectPath == "" || !strings.Contains(path, "$CI_PROJECT_") {
		return path
	}

	namespace, name := projectPath, projectPath
	if i := strings.LastIndex(projectPath, "/"); i >= 0 {
		namespace = projectPath[:i] // group path, e.g. "swepy/cicd-templates"
		name = projectPath[i+1:]    // project slug, e.g. "ci-trigger"
	}
	rootNamespace, _, _ := strings.Cut(projectPath, "/") // top-level group, e.g. "swepy"

	// ReplaceAllLiteralString avoids interpreting "$" in the replacement value
	// as a capture-group reference (GitLab paths never contain "$", but this is
	// defensive and free).
	path = reCIProjectRootNamespace.ReplaceAllLiteralString(path, rootNamespace)
	path = reCIProjectNamespace.ReplaceAllLiteralString(path, namespace)
	path = reCIProjectPath.ReplaceAllLiteralString(path, projectPath)
	path = reCIProjectName.ReplaceAllLiteralString(path, name)
	return path
}

// SplitComponentPath splits a component's clean path (no instance, no version)
// into the project full path and the component name. GitLab component includes
// are always <project-full-path>/<component-name>, so the project is
// everything before the final "/": "vendor/components/build" gives
// "vendor/components" and "build". Used to resolve the project's catalog
// resource / git tags (#156).
//
// Pair it with ParseGitlabComponentPath, which strips the instance and the
// version first. Exported because an embedding host otherwise hand-rolls the
// same split, and a component name taken from the wrong segment silently
// mismatches the catalogue lookup - the component is then reported as having
// no published version rather than as up to date.
func SplitComponentPath(cleanPath string) (project string, component string) {
	i := strings.LastIndex(cleanPath, "/")
	if i < 0 {
		return "", cleanPath
	}
	return cleanPath[:i], cleanPath[i+1:]
}

// isFullCommitSHA reports whether s is a 40-character lowercase hex commit
// SHA. SHA-pinned includes are unambiguous, so ref-confusion (ISSUE-402)
// skips them.
func isFullCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// shouldProbeRefAmbiguity reports whether a pinned include version is a
// literal symbolic ref worth probing for a tag/branch collision
// (ref-confusion, ISSUE-402). Exempt: empty (local include, no ref),
// ~latest / latest (catalog-resolved, not a literal ref), HEAD, and full
// commit SHAs (unambiguous by construction).
func shouldProbeRefAmbiguity(version string) bool {
	switch strings.TrimSpace(version) {
	case "", "~latest", "latest", "HEAD":
		return false
	}
	return !isFullCommitSHA(strings.TrimSpace(version))
}

// searchSourceProjectTags lists the tags of an include's SOURCE project, and
// reports whether the listing was established at all.
//
// On a run whose data a host supplies, that listing is the host's to collect
// and there is no observation carrying it: the tag query is skipped rather
// than sent, because a pipeline job holding no credential for another
// project can only turn a missing listing into a 401 and an error line. The
// caller treats a listing that was not established the same either way for
// the up-to-date comparison itself - with no tags there is no latest
// version - but observationMissing tells the two apart for the reason an
// operator sees: a platform run that never asked reads differently from a
// standalone run whose own query failed.
func searchSourceProjectTags(
	sourceProject, token string,
	conf *configuration.Configuration,
	l *logrus.Entry,
) (tags []string, known bool, observationMissing bool) {
	if conf.PlatformRun.Engaged() {
		l.WithField("sourceProject", sourceProject).
			Debug("No tag listing served for this include's source project; its latest version is unknown")
		return nil, false, true
	}
	tags, errPlatform, err := SearchTags(sourceProject, token, conf.GitlabURL, conf)
	if err != nil || errPlatform != nil {
		l.WithFields(logrus.Fields{
			"err":         err,
			"errPlatform": errPlatform,
		}).Debug("Could not fetch tags from source project")
		return nil, false, false
	}
	return tags, true, false
}

// appendUnique adds label to list unless it is already there. An include can
// be short of more than one observation, and the list is read as the set of
// includes nothing was served about, so naming one of them twice would make
// the report look like two.
func appendUnique(list []string, label string) []string {
	for _, existing := range list {
		if existing == label {
			return list
		}
	}
	return append(list, label)
}

// includeLabel names an include for the diagnostic lists, falling back to its
// source project when GitLab returned no location for it. It is what an
// operator reads to find the include in their own CI file, so it must never
// come out empty.
func includeLabel(include MergedCIConfResponseInclude) string {
	if loc := strings.TrimSpace(include.Location); loc != "" {
		return loc
	}
	return include.Extra.Project
}

// latestSemver returns the newest version from versions using semantic-version
// ordering, falling back to lexicographic order for non-semver strings. Returns
// "" for an empty slice.
func latestSemver(versions []string) string {
	if len(versions) == 0 {
		return ""
	}
	out := append([]string(nil), versions...)
	sort.Slice(out, func(i, j int) bool {
		v1, e1 := gover.NewVersion(out[i])
		v2, e2 := gover.NewVersion(out[j])
		if e1 == nil && e2 == nil {
			return v1.GreaterThan(v2)
		}
		return out[i] > out[j]
	})
	return out[0]
}

// latestCatalogVersion returns the newest released version of the resource that
// still carries the named component. Components are versioned with their
// project, but a component can be added or removed across releases, so we only
// consider versions that actually contain it.
func latestCatalogVersion(resource *CICatalogResource, component string) string {
	if resource == nil {
		return ""
	}
	candidates := make([]string, 0, len(resource.Versions))
	for _, v := range resource.Versions {
		for _, c := range v.Components {
			if c.Name == component {
				candidates = append(candidates, v.Name)
				break
			}
		}
	}
	return latestSemver(candidates)
}

// extractInputsFromInclude extracts inputs from a single include entry and generates its hash
// includeEntry can be a string (simple include) or a map (include with properties)
// Returns: hash (uint64), inputs (map), error
func extractInputsFromInclude(includeEntry interface{}, instanceURL, projectPath string) (uint64, map[string]interface{}, error) {
	// If it's a string, create a simple include origin
	if includeStr, ok := includeEntry.(string); ok {
		// Simple string includes are typically templates or remote URLs
		includeOrigin := IncludeOriginWithoutRef{
			Location: includeStr,
			Type:     "", // Will be empty for simple strings
			Project:  "",
		}
		hash, err := generateIncludeHash(includeOrigin)
		return hash, nil, err
	}

	// If it's a map, extract location, type, project and inputs
	if includeMap, ok := includeEntry.(map[interface{}]interface{}); ok {
		var includeOrigin IncludeOriginWithoutRef
		var inputs map[string]interface{}

		// Check each possible include type and populate IncludeOriginWithoutRef
		if component, ok := includeMap["component"].(string); ok {
			includeOrigin.Location = component
			includeOrigin.Type = glOriginComponent
		} else if local, ok := includeMap["local"].(string); ok {
			includeOrigin.Location = local
			includeOrigin.Type = glOriginLocal
		} else if file, ok := includeMap["file"].(string); ok {
			includeOrigin.Location = file
			includeOrigin.Type = glOriginProject
			if project, ok := includeMap["project"].(string); ok {
				includeOrigin.Project = project
			}
		} else if remote, ok := includeMap["remote"].(string); ok {
			includeOrigin.Location = remote
			includeOrigin.Type = glOriginRemote
		} else if template, ok := includeMap["template"].(string); ok {
			includeOrigin.Location = template
			includeOrigin.Type = glOriginTemplate
		}

		// Extract inputs if present
		if inputsRaw, ok := includeMap["inputs"]; ok {
			inputs = make(map[string]interface{})
			// Convert map[interface{}]interface{} to map[string]interface{}
			if inputsMap, ok := inputsRaw.(map[interface{}]interface{}); ok {
				for k, v := range inputsMap {
					if keyStr, ok := k.(string); ok {
						inputs[keyStr] = v
					}
				}
			}
		}

		// For components, normalize the location (remove version) to match the main loop logic
		// This ensures the hash will match between the original config and the merged response
		if includeOrigin.Type == glOriginComponent {
			instance, cleanPath, _ := ParseGitlabComponentPath(includeOrigin.Location, instanceURL)

			// Resolve GitLab CI variables to actual instance name
			// In the main loop, GitLab has already resolved these, so we need to match
			if instance == "$CI_SERVER_HOST" || instance == "$CI_SERVER_FQDN" || instance == "$CI_SERVER_URL" {
				// Extract the actual instance name from the instance URL
				actualInstance := strings.TrimPrefix(instanceURL, "https://")
				actualInstance = strings.TrimPrefix(actualInstance, "http://")
				instance = actualInstance
			}

			// GitLab also resolves predefined project variables ($CI_PROJECT_NAMESPACE,
			// ...) in the component path before fetching it, so the main-loop hash is
			// built from the resolved path. Substitute them here too, otherwise the
			// hash mismatches, the include's inputs are dropped, and an overridden
			// component job is misreported as hardcoded (ISSUE-401, #286).
			cleanPath = resolvePredefinedProjectVars(cleanPath, projectPath)

			includeOrigin.Location = instance + "/" + cleanPath
		}

		// Generate hash using the same method as the main loop
		hash, err := generateIncludeHash(includeOrigin)
		return hash, inputs, err
	}

	return 0, nil, nil
}

// generateIncludeHash generates a hash from an IncludeOriginWithoutRef
// This uses the same logic as the main loop for consistency
func generateIncludeHash(includeOrigin IncludeOriginWithoutRef) (uint64, error) {
	gitlabIncludeOriginByte, err := json.Marshal(includeOrigin)
	if err != nil {
		return 0, err
	}
	return utils.GenerateFNVHash(gitlabIncludeOriginByte), nil
}

// buildIncludeInputsMap builds a map of include hash to inputs from the GitLab CI configuration
// The map is used to pass the correct inputs when fetching includes
// Uses the same hash mechanism as the main origin detection loop for consistency
func buildIncludeInputsMap(gitlabConf *GitlabCIConf, instanceURL, projectPath string) map[uint64]map[string]interface{} {
	includeInputsMap := make(map[uint64]map[string]interface{})

	if gitlabConf == nil || gitlabConf.Include == nil {
		return includeInputsMap
	}

	// Process each include entry
	for _, includeEntry := range gitlabConf.Include {
		hash, inputs, err := extractInputsFromInclude(includeEntry, instanceURL, projectPath)
		if err != nil || hash == 0 {
			continue
		}

		// Store inputs for this hash
		if len(inputs) > 0 {
			includeInputsMap[hash] = inputs
		}
	}

	return includeInputsMap
}

////////////////////////
// DataCollection run //
////////////////////////

func (dc *GitlabPipelineOriginDataCollection) Run(project *ProjectInfo, token string, conf *configuration.Configuration) (*GitlabPipelineOriginData, *GitlabPipelineOriginMetrics, error) {
	l := l.WithFields(logrus.Fields{
		"dataCollection":        "GitlabPipelineOrigin",
		"dataCollectionVersion": DataCollectionTypeGitlabPipelineOriginVersion,
		"project":               project.Path,
	})
	l.Info("Start data collection")

	////////////////////////
	// Initialize results //
	////////////////////////

	data := &GitlabPipelineOriginData{}
	data.CiValid = true
	data.CiMissing = false
	data.LimitedAnalysis = false
	data.JobMap = make(map[string]*GitlabPipelineJobData)
	data.JobExtendsMap = make(map[string][]string)
	data.JobHardcodedMap = make(map[string]bool)
	data.JobHardcodedContent = make(map[string]interface{})
	data.Origins = []GitlabPipelineOriginDataFull{}
	data.ConfString = ""
	data.MergedConf = nil
	data.MergedResponse = nil

	metrics := &GitlabPipelineOriginMetrics{}

	//////////////////////////////
	// Fetch info from the repo //
	//////////////////////////////

	var err error

	// Get all infos about the CI configuration
	// Use project.AnalyzeBranch as ref (set via --branch CLI flag, defaults to DefaultBranch)
	data.Conf, data.MergedConf, data.MergedResponse, data.ConfString, _, err = GetFullGitlabCI(project, project.AnalyzeBranch, token, conf.GitlabURL, conf)

	// An EMPTY root file beside a merged pipeline that has jobs is not a
	// configuration anyone writes: an empty root declares no includes, so
	// the merge would be empty too. The pair therefore means the root was
	// not read - the tolerated failure in GetFullGitlabCI, or a
	// ci_config_path pointing into another project. Inferring it here keeps
	// GetFullGitlabCI's signature, which the platform also calls.
	if conf.PlatformRun.Engaged() && strings.TrimSpace(data.ConfString) == "" &&
		data.MergedConf != nil && len(data.MergedConf.GitlabJobs) > 0 {
		data.RawConfigUnavailable = true
		l.Warn("The project's own CI file was not read; the controls that compare against it will report not_evaluable")
	}
	if err != nil {
		data.LimitedAnalysis = true
		data.CiValid = false
		data.CiMissing = false

		// Check if this is a 404 error when project.NotFound is false
		if strings.Contains(err.Error(), "404") && !project.NotFound {
			// A 404 on the CI config is ambiguous: the requested branch may
			// not exist, or it exists but simply has no .gitlab-ci.yml. Tell
			// them apart so a non-existent --branch fails loudly instead of
			// rendering a confusing limited report at 0%/FAILED with a
			// 100/100 score (#222). A branch probe that itself fails (auth,
			// network) falls through to the limited-data path rather than
			// masking the original error.
			if exists, berr := BranchExists(project.ID, project.AnalyzeBranch, token, conf.GitlabURL, conf); berr == nil && !exists {
				return nil, nil, fmt.Errorf("branch or ref %q not found in %s", project.AnalyzeBranch, project.Path)
			}
			// In this case, it's CI missing rather than an analysis error
			data.CiMissing = true
			data.CiValid = true // It's not really valid (missing) but we keep it to avoid false positive on "invalid"
			l.WithError(err).Warn("Unable to retrieve project's CI configuration (404). CI is missing but project exists. Data collection will continue with limited data.")
		} else {
			data.CiValid = false
			// Store the error as a CI error so it can be shown in the output
			data.CiErrors = []string{err.Error()}
			l.WithError(err).Warn("Unable to retrieve project's CI merged configuration. Data collection will continue with limited data.")
		}

	} else if data.MergedResponse != nil && (len(data.MergedResponse.CiConfig.Errors) > 0 || data.MergedResponse.CiConfig.Status == "INVALID") {

		if data.ConfString == "" {
			data.CiMissing = true
			data.CiValid = true // It's not really valid (missing) but we keep it to avoid false positive on "invalid"
		} else {
			data.CiMissing = false // CI exists but has errors
			data.CiValid = false
		}
		data.LimitedAnalysis = true
		l.WithField("errors", data.MergedResponse.CiConfig.Errors).Warn("Pipeline has configuration errors. Data collection will continue with limited data.")

	} else if data.MergedResponse == nil || data.MergedConf == nil {

		data.LimitedAnalysis = true
		data.CiValid = true   // It's not really valid (missing) but we keep it to avoid false positive on "invalid"
		data.CiMissing = true // CI is empty/missing
		l.Warn("Pipeline is empty. Data collection will continue with limited data.")

	}

	// If we weren't able to retrieve the pipelines (invalid configuration, archived project, unauthorized, ...), we stop here
	if data.LimitedAnalysis {
		// Return empty result for limited analysis
		return data, metrics, nil
	}

	// Component latest-version resolution (#156).
	//
	// We no longer enumerate the whole instance catalog up front
	// (ciCatalogResources(scope: ALL)): on gitlab.com that query returns a
	// ~2 MB / 30 s+ payload that exceeds the HTTP timeout, gets cancelled, and
	// silently leaves every component "up to date". Instead each component
	// include resolves its project on demand via a targeted
	// ciCatalogResource(fullPath:) lookup (cheap and complete). Results are
	// cached per project so repeated includes from the same project share one
	// query.
	catalogCache := map[string]*CICatalogResource{}
	catalogTried := map[string]bool{}
	resolveComponentLatest := func(inc MergedCIConfResponseInclude, project, component string) (latest, webPath, repoName string) {
		webPath = "/" + project
		repoName = component
		// A host-supplied catalogue answers without a request. It is cached
		// under the project exactly like a fetched one, so a later include
		// of the same project reuses it rather than reaching for the
		// network, and so VersionLookupsFailed stays untouched: nothing
		// failed, because nothing was attempted.
		//
		// What arrives is the raw listing, not a "latest version".
		// latestCatalogVersion below applies the rule that only versions
		// still carrying THIS component count - the rule a host that
		// reduced the listing first would have to reimplement, and get
		// subtly wrong for a component dropped in a later version.
		if !catalogTried[project] && inc.SourceCatalog != nil {
			catalogCache[project] = inc.SourceCatalog
			catalogTried[project] = true
		}
		// The catalogue query hits the component's SOURCE project, which is
		// the host's lane on a run it supplies. It served no listing for
		// this one, and a pipeline job holding no credential for that
		// project would only turn the missing listing into a 401 and an
		// error line. Recorded as a platform gap, not a failed lookup:
		// nothing was attempted, because in platform mode this project's
		// query is the platform's to make and it did not make this one. The
		// up-to-date rule still skips an include it has nothing to compare
		// against, but the reason sent to the operator names the platform
		// rather than a token or a permission this run never used.
		if !catalogTried[project] && conf.PlatformRun.Engaged() {
			data.VersionObservationsMissing = appendUnique(data.VersionObservationsMissing, project)
			l.WithField("project", project).Debug("No catalogue served for this component; its latest version is unknown")
			catalogTried[project] = true
		}
		if !catalogTried[project] {
			r, qerr := GetGitlabCIComponentResource(project, token, conf.GitlabURL, conf)
			if qerr != nil {
				// Recorded, not just logged: with no catalogue answer the
				// component has no known latest version, and the up-to-date
				// rule skips an include with no latest version rather than
				// reporting it out of date. Silence here reads as "every
				// component is current".
				data.VersionLookupsFailed = append(data.VersionLookupsFailed, project)
				l.WithError(qerr).WithField("project", project).Debug("catalog resource lookup failed")
			}
			catalogCache[project] = r
			catalogTried[project] = true
		}
		if r := catalogCache[project]; r != nil {
			latest = latestCatalogVersion(r, component)
			if r.WebPath != "" {
				webPath = r.WebPath
			}
			if r.Name != "" {
				repoName = r.Name
			}
		}
		return latest, webPath, repoName
	}

	////////////////////////////////////////////////////////
	// Build map of include identifiers to their inputs  //
	////////////////////////////////////////////////////////

	// This map will help us pass the correct inputs when fetching includes
	// Key: include hash (same hash used for origin tracking)
	// Value: map of input name to input value
	// Job attribution for every include, derived once through the same
	// exported entry point an embedding host calls.
	//
	// This loop used to resolve each include inline, which made
	// DeriveIncludeJobs a SECOND implementation of the same rules - the
	// nested test, the inputs-hash lookup, the resolve-or-degrade decision.
	// Two copies of a judgement agree only by coincidence, which is the
	// whole argument this package makes to the platform; it would be a poor
	// one to break here.
	//
	// The error is not fatal: a request that could not be started at all
	// leaves every entry Known false, and the loop degrades each include
	// exactly as it would have on an individual failure.
	includeJobs, deriveErr := DeriveIncludeJobs(IncludeJobsRequest{
		RawConfig:   data.Conf,
		Includes:    data.MergedResponse.CiConfig.Includes,
		Stages:      data.MergedConf.Stages,
		ProjectPath: project.Path,
		Token:       token,
		APIURL:      conf.GitlabURL,
		SHA:         project.LatestHeadCommitSha,
		Conf:        conf,
	})
	if deriveErr != nil {
		l.WithError(deriveErr).Warn("Include attribution could not be derived; every include will report unresolved")
		includeJobs = make([]IncludeJobs, len(data.MergedResponse.CiConfig.Includes))
	}

	//////////////////
	// Extract data //
	//////////////////

	// Check all job in unmerged conf to identify hardcoded jobs (it can be
	// overrides, this will be detected later)
	for name, content := range data.Conf.GitlabJobs {
		data.JobHardcodedMap[name] = true
		data.JobHardcodedContent[name] = content
	}

	// Build the list of all job (not checking origin yet)
	if data.MergedConf != nil {
		for name, content := range data.MergedConf.GitlabJobs {

			// Add logging info
			lJob := l.WithField("jobName", name)
			lJob.Debug("Start to analyze a job from merged conf")

			// Parse the job
			var job *GitlabJob
			job, err = ParseGitlabCIJob(content)
			if err != nil {
				l.WithError(err).Error("Unable to parse the job retrieved from CI conf")
				return data, metrics, err
			}

			// Get the extends value
			extends := []string{}
			if job.Extends != nil {
				extendsResult, err := GetExtends(job.Extends)
				if err != nil {
					lJob.WithError(err).WithField("extends", job.Extends).Error("Unable to parse job extends")
					continue
				}
				if extendsResult != nil {
					extends = extendsResult
				}
			}

			// Count job lines
			yamlData, err := yaml.Marshal(job)
			if err != nil {
				lJob.WithError(err).Error("Could not marshal the job")
			}
			jobLines := strings.Count(string(yamlData), "\n")

			// Create result data for the job
			jobData := GitlabPipelineJobData{}
			jobData.Name = name
			jobData.Extends = extends
			jobData.Lines = jobLines
			jobData.IsHardcoded = false
			jobData.IsOverridden = false

			// Check if hardcoded
			if _, ok := data.JobHardcodedMap[name]; ok {
				jobData.IsHardcoded = true
			}

			lJob.Debug("Job added to result list")

			data.JobMap[name] = &jobData

			// If the job extends another job(s), add a reference to extends map
			for _, jobExtendSource := range extends {
				data.JobExtendsMap[jobExtendSource] = append(data.JobExtendsMap[jobExtendSource], name)
			}
		}
	}

	/////////////////////////////////////////////////////////////////////////
	////// Loop over all "includes" to find what job they contains and add //
	////// origin info to jobs previously listed                           //
	/////////////////////////////////////////////////////////////////////////

	if data.MergedResponse != nil {
		for i, include := range data.MergedResponse.CiConfig.Includes {

			// Add logging info
			lInclude := l.WithField("include", include)
			lInclude.Debug("Include analysis in progress")

			////////////////////////////////////////////////////////
			////////// Check if include is a first-level include //
			////////////////////////////////////////////////////////

			// Context: the merged response contains all includes, even those
			// nested in another includes.
			// To detect if the origin is not first level (so, nested), we just check if
			// contextProject is different that the current project
			isNested := false
			if includeJobs[i].Nested {
				lInclude.Debug("Nested include found")
				isNested = true
				// NOTE: there is a case of nested include we don't detect yet:
				// .gitlab-ci.yml => include a local file local.yml
				//  local.yml => include anything                    => we don't detect this is a nested include
			}

			///////////////////////////////////////////////////////////////////////
			////////// Initialize the job origin data with current include data  //
			///////////////////////////////////////////////////////////////////////

			originData := GitlabPipelineOriginDataFull{}
			originData.FromPlumber = false
			originData.FromGitlabCatalog = false
			originData.Version = ""
			originData.UpToDate = false
			originData.Nested = isNested
			originData.PlumberOrigin = GitlabPipelineJobPlumberOrigin{}
			originData.GitlabComponent = GitlabPipelineJobGitlabComponent{}
			originData.GitlabIncludeOrigin = IncludeOriginWithoutRef{
				Location: include.Location,
				Type:     include.Type,
				Project:  include.Extra.Project,
			}

			// Prepare latest ref slice to check version
			latestRefs := []string{gitHeadRef, project.DefaultBranch, plumberLatestTag, glTildeLatestTag, mainBranch, masterBranch}

			// Create a hash to be able to distinguish each origin
			gitlabIncludeOriginByte, err := json.Marshal(originData.GitlabIncludeOrigin)
			if err != nil {
				lInclude.WithError(err).Error("Unable to marshal the include origin to generate its hash")
				return data, metrics, err
			}
			originData.OriginHash = utils.GenerateFNVHash(gitlabIncludeOriginByte)

			///////////////////////////////////////////////////////////
			////////// Extract specific data for each type of include //
			///////////////////////////////////////////////////////////

			switch include.Type {

			// GitLab component
			case glOriginComponent:

				// Set type
				originData.OriginType = originComponent

				// Extract instance, clean path, and version
				instance, cleanPath, version := ParseGitlabComponentPath(originData.GitlabIncludeOrigin.Location, conf.GitlabURL)

				// Remove version to avoid it to be split in SQL "group by" on GitlabIncludeOrigin
				originData.GitlabIncludeOrigin.Location = instance + "/" + cleanPath

				// Regenerate the hash with the updated location
				gitlabIncludeOriginByteWithoutVersion, err := json.Marshal(originData.GitlabIncludeOrigin)
				if err != nil {
					lInclude.WithError(err).Error("Unable to marshal the include origin to re-generate its hash with the updated location without version")
					return data, metrics, err
				}
				originData.OriginHash = utils.GenerateFNVHash(gitlabIncludeOriginByteWithoutVersion)

				// Set the version
				originData.Version = version

				// Resolve the component's latest published version via a targeted
				// catalog lookup (cached), falling back to the project's git tags (#156).
				project, componentName := SplitComponentPath(cleanPath)
				if componentName == "" {
					lInclude.Warning("Component name is empty. It should not happen.")
					continue
				}

				// Record the project half of the split. The GraphQL merged
				// response fills extra.project for a project include only, so
				// without this a component include travels to the bill of
				// materials with an empty project, and the platform, which
				// keys a component node on project + component name, skips it
				// as unkeyable. Set for EVERY component include, resolved
				// against the catalogue or not: the key is a fact of the
				// include's path, not of what the catalogue answered.
				//
				// Deliberately AFTER the hash regeneration above: the origin
				// hash is the identifier findings and per-include inputs are
				// looked up by, and includeOriginHash (include_jobs.go)
				// recomputes it from the merged response, where this project
				// does not exist. Setting it here leaves both byte-identical
				// (TestComponentIncludeOriginHashIgnoresTheProject).
				originData.GitlabIncludeOrigin.Project = project
				latestVersion, webPath, repoName := resolveComponentLatest(include, project, componentName)
				if latestVersion != "" {
					originData.FromGitlabCatalog = true
					originData.GitlabComponent = GitlabPipelineJobGitlabComponent{
						RepoFullPath:           project + "/" + componentName,
						RepoWebPath:            webPath,
						RepoName:               repoName,
						ComponentName:          componentName,
						ComponentIncludePath:   instance + "/" + cleanPath,
						ComponentLatestVersion: latestVersion,
					}
					originData.UpToDate = IsUpToDate(version, latestVersion, latestRefs)
					lInclude.WithFields(logrus.Fields{
						"cleanPath":     cleanPath,
						"componentName": componentName,
						"latestVersion": latestVersion,
						"upToDate":      originData.UpToDate,
					}).Debug("Resolved GitLab component latest version")
				} else {
					lInclude.WithField("cleanPath", cleanPath).Debug("Could not resolve latest version for component (not in catalog and no semver tags)")
				}

				// ref-confusion (ISSUE-402): a component pinned to a name that
				// resolves upstream as BOTH a tag and a branch is ambiguous.
				// Fail-safe — only a confirmed tag+branch double-hit sets the
				// flag; a SHA or ~latest leaves it false. A probe that could
				// not be COMPLETED also leaves it false, which is right for
				// the flag and wrong for the report, so it is recorded
				// separately and the caller withholds the control's verdict.
				if shouldProbeRefAmbiguity(version) {
					tagExists, branchExists, known, observationMissing := refExistence(include, project, version, token, conf, lInclude)
					switch {
					case observationMissing:
						data.ObservationsMissing = appendUnique(data.ObservationsMissing, includeLabel(include))
					case !known:
						data.RefProbesFailed = append(data.RefProbesFailed, project+"@"+version)
					case tagExists && branchExists:
						originData.RefIsAmbiguous = true
						lInclude.WithFields(logrus.Fields{"project": project, "ref": version}).Debug("Component ref resolves as both a tag and a branch (ref-confusion)")
					}
				}

			// External file (project)
			case glOriginProject:

				// Set type
				originData.OriginType = originProject
				// Set version from ref
				originData.Version = include.Extra.Ref

				// ref-confusion (ISSUE-402): a project include whose ref
				// resolves as BOTH a tag and a branch in the source project is
				// ambiguous. Fail-safe — confirmed tag+branch double-hit only,
				// with a probe that could not be completed recorded rather
				// than folded into "unambiguous" (see the component case).
				if include.Extra.Project != "" && shouldProbeRefAmbiguity(include.Extra.Ref) {
					tagExists, branchExists, known, observationMissing := refExistence(include, include.Extra.Project, include.Extra.Ref, token, conf, lInclude)
					switch {
					case observationMissing:
						data.ObservationsMissing = appendUnique(data.ObservationsMissing, includeLabel(include))
					case !known:
						data.RefProbesFailed = append(data.RefProbesFailed, include.Extra.Project+"@"+include.Extra.Ref)
					case tagExists && branchExists:
						originData.RefIsAmbiguous = true
						lInclude.WithFields(logrus.Fields{"project": include.Extra.Project, "ref": include.Extra.Ref}).Debug("Project include ref resolves as both a tag and a branch (ref-confusion)")
					}
				}

				// Try to detect if this project include is outdated by checking tags
				// The ref format can be: templates/go/go@0.1.0
				// We need to extract the prefix (templates/go/go@) and find the latest version
				if include.Extra.Project != "" && include.Extra.Ref != "" {
					// Check if ref contains @ (version separator)
					if strings.Contains(include.Extra.Ref, "@") {
						parts := strings.Split(include.Extra.Ref, "@")
						if len(parts) == 2 {
							prefix := parts[0] + "@"
							currentVersion := parts[1]
							originData.Version = currentVersion

							// The template identity is a fact of the ref itself, not of
							// whether the tag listing below succeeds: a private source
							// project answers the listing with a 403, and that must
							// degrade only the up-to-date verdict, never drop the
							// include's identity (it would otherwise read as an
							// unrelated, unversioned include everywhere the identity is
							// used - job attribution, forbidden-version reporting).
							originData.PlumberOrigin.Path = prefix[:len(prefix)-1] // Remove trailing @
							originData.FromPlumber = true

							// Fetch tags from the source project
							lInclude.WithFields(logrus.Fields{
								"sourceProject":  include.Extra.Project,
								"prefix":         prefix,
								"currentVersion": currentVersion,
							}).Debug("Fetching tags to check for outdated version")

							tags, tagsKnown, tagsObservationMissing := searchSourceProjectTags(include.Extra.Project, token, conf, lInclude)
							if !tagsKnown {
								// Same reasoning as the catalogue lookup above:
								// no tag listing means no latest version, and
								// no latest version means the include is
								// skipped rather than judged. A platform run
								// that never asked for this listing names the
								// platform; a standalone run whose own query
								// failed names the failed lookup instead.
								if tagsObservationMissing {
									data.VersionObservationsMissing = appendUnique(data.VersionObservationsMissing, include.Extra.Project)
								} else {
									data.VersionLookupsFailed = append(data.VersionLookupsFailed, include.Extra.Project)
								}
							} else {
								// Find all tags matching the prefix and extract versions
								var matchingVersions []string
								for _, tag := range tags {
									if strings.HasPrefix(tag, prefix) {
										tagVersion := strings.TrimPrefix(tag, prefix)
										if tagVersion != "" {
											matchingVersions = append(matchingVersions, tagVersion)
										}
									}
								}

								if len(matchingVersions) > 0 {
									// Sort versions (newest first) using semantic versioning
									sort.Slice(matchingVersions, func(i, j int) bool {
										v1, err1 := gover.NewVersion(matchingVersions[i])
										v2, err2 := gover.NewVersion(matchingVersions[j])
										if err1 == nil && err2 == nil {
											return v1.GreaterThan(v2)
										}
										return matchingVersions[i] > matchingVersions[j]
									})

									latestVersion := matchingVersions[0]
									originData.PlumberOrigin.LatestVersion = latestVersion

									// Check if up to date
									originData.UpToDate = IsUpToDate(currentVersion, latestVersion, latestRefs)

									lInclude.WithFields(logrus.Fields{
										"currentVersion":   currentVersion,
										"latestVersion":    latestVersion,
										"matchingVersions": matchingVersions,
										"upToDate":         originData.UpToDate,
										"fromPlumber":      originData.FromPlumber,
									}).Debug("Version check completed for project include")
								}
							}
						}
					}
				}

			// Local file
			case glOriginLocal:
				originData.OriginType = originLocal

			// External file (remote)
			case glOriginRemote:
				originData.OriginType = originRemote

			// GitLab template
			case glOriginTemplate:
				originData.OriginType = originTemplate

			default:
				lInclude.WithField("include.Type", include.Type).Error("Unknown include type")
			}

			////////////////////////////////////////////////////////////////////////////////////
			////////// Get all job from the current include excepted if it's a nested include //
			////////////////////////////////////////////////////////////////////////////////////

			// Skip fetching if it's a nested include
			if isNested {
				lInclude.Debug("Skipping nested include from another project context")
				// Initialize empty jobs list for this origin
				originData.Jobs = make([]GitlabPipelineJobData, 0)
				// Add current include (origin) data to the result
				data.Origins = append(data.Origins, originData)
				continue
			}

			// include:local is just the project's own CI config split into
			// multiple files — those jobs are treated as hardcoded since they
			// don't come from reusable external sources (components, templates,
			// project files from other repos, remote URLs).
			isLocalInclude := include.Type == glOriginLocal

			// The attribution derived above. Known false means the include
			// could not be resolved, which is NOT an include that
			// contributed nothing: its jobs are still in the merged
			// pipeline with nothing attributing them upstream, so they read
			// as project-authored and the rules keyed on that distinction
			// fire on them.
			jobsFromInclude := includeJobs[i].Jobs
			if !includeJobs[i].Known {
				if includeJobs[i].ObservationMissing {
					// Served without its attribution, on a run where
					// collecting it is not this job's to do. Nothing failed
					// and nothing is wrong with the pipeline, so this is a
					// note rather than an error: the controls that need the
					// attribution report not_evaluable and name the gap.
					lInclude.Debug("Include observation not served; the controls needing it are not evaluable")
					data.ObservationsMissing = appendUnique(data.ObservationsMissing, includeLabel(include))
					continue
				}
				lInclude.Error("Unable to resolve include; its attribution is unknown")
				// Record the dropped include so the caller can flag the run
				// degraded: its jobs are missing from the analysis (#220).
				data.IncludesFailed = append(data.IncludesFailed, includeLabel(include))
				// If we cannot retrieve the include, next
				continue
			}
			lInclude.WithField("jobs", jobsFromInclude).Debug("Job list to analyze")

			// Initialize originData.Jobs to avoid it to be nil
			originData.Jobs = make([]GitlabPipelineJobData, 0, len(jobsFromInclude))

			////////////////////////////////////////////////////////////////////
			////////// Add origin data to all jobs that extends jobs from the //
			////////// current include                                        //
			////////////////////////////////////////////////////////////////////

			for _, jobExtendSource := range jobsFromInclude {

				// If job is not extended by any other job, next
				if _, ok := data.JobExtendsMap[jobExtendSource]; !ok {
					continue
				}

				for _, job := range data.JobExtendsMap[jobExtendSource] {

					// If job does not exist in final result, next
					if _, ok := data.JobMap[job]; !ok {
						lInclude.WithFields(logrus.Fields{
							"allJobsFromMergedResult": data.JobMap,
							"jobExtendSource":         jobExtendSource,
							"jobExtendMap":            data.JobExtendsMap[jobExtendSource],
						}).Error("Job extended by a job from an include does not exist in merged final result")
						continue
					}

					// If job was in hardocoded list, it means it has overrides
					if _, ok := data.JobHardcodedMap[job]; ok {
						if isLocalInclude {
							// Local include: keep as hardcoded
							data.JobHardcodedMap[job] = true
							data.JobMap[job].IsHardcoded = true
						} else {
							// External include: not hardcoded
							data.JobHardcodedMap[job] = false
							data.JobMap[job].IsHardcoded = false

							// Job is overridden
							data.JobMap[job].IsOverridden = true
						}
					}

					// Add the job to this origin
					originData.Jobs = append(originData.Jobs, *data.JobMap[job])
				}
			}

			//////////////////////////////////////////////////////////////////
			////////// Add origin data to all jobs directly coming from the //
			////////// current include                                      //
			//////////////////////////////////////////////////////////////////

			for _, job := range jobsFromInclude {

				// If job does not exist in final result, next
				if _, ok := data.JobMap[job]; !ok {
					lInclude.WithFields(logrus.Fields{
						"currentJobFromInclude":   job,
						"allJobsFromMergedResult": data.JobMap,
					}).Error("Job retrieved in include does not exist in merged final result")
					continue
				}

				if isLocalInclude {
					// Local include: mark job as hardcoded
					data.JobHardcodedMap[job] = true
					data.JobMap[job].IsHardcoded = true
				} else if _, ok := data.JobHardcodedMap[job]; ok {
					// External include: not hardcoded, it has overrides
					data.JobHardcodedMap[job] = false
					data.JobMap[job].IsHardcoded = false

					// Job is overridden
					data.JobMap[job].IsOverridden = true
				}

				// Add the job to this origin
				originData.Jobs = append(originData.Jobs, *data.JobMap[job])
			}

			// Add current include (origin) data to the result
			data.Origins = append(data.Origins, originData)
		}

		/////////////////////////////////////////////////
		////////// Create an origin for hardcoded jobs //
		/////////////////////////////////////////////////

		originData := GitlabPipelineOriginDataFull{}
		originData.PlumberOrigin = GitlabPipelineJobPlumberOrigin{}
		originData.GitlabComponent = GitlabPipelineJobGitlabComponent{}
		originData.GitlabIncludeOrigin = IncludeOriginWithoutRef{}
		originData.OriginType = originHardcoded
		originData.Jobs = make([]GitlabPipelineJobData, 0, len(data.JobHardcodedMap))

		// Add all hardcoded jobs (excluding overridden jobs)
		for name, isHardcoded := range data.JobHardcodedMap {

			// Skip if not actually hardcoded (i.e., it's overridden)
			if !isHardcoded {
				continue
			}

			// Search in jobMap (all job from merged version)
			if _, jobFound := data.JobMap[name]; !jobFound {
				l.WithField("jobHardcoded", name).Warning("Job hardcoded in conf is not found in job list from merged conf")
				continue
			}
			originData.Jobs = append(originData.Jobs, *data.JobMap[name])
		}
		// Add hardcoded origin data to the result
		data.Origins = append(data.Origins, originData)
	}

	// Compute metrics

	// Job metrics
	metrics.JobTotal, metrics.JobHardcoded = jobTotals(data)

	// Origin metrics
	metrics.OriginTotal = uint(len(data.Origins))

	// Count origins by type
	for _, origin := range data.Origins {
		switch origin.OriginType {
		case originComponent:
			metrics.OriginComponent++
		case originLocal:
			metrics.OriginLocal++
		case originProject:
			metrics.OriginProject++
		case originRemote:
			metrics.OriginRemote++
		case originTemplate:
			metrics.OriginTemplate++
		}

		// Count GitLab catalog origins
		if origin.FromGitlabCatalog {
			metrics.OriginGitLabCatalog++
		}

		// Count outdated origins (those that are not up to date). FromPlumber
		// alone only says the include's identity is known from its ref; a
		// Plumber-origin include with no LatestVersion resolved was never
		// compared against anything (its upstream tag listing failed), so
		// it must not be counted as outdated on the strength of the
		// zero-valued UpToDate field.
		plumberOutdated := origin.FromPlumber && origin.PlumberOrigin.LatestVersion != "" && !origin.UpToDate
		catalogOutdated := origin.FromGitlabCatalog && !origin.UpToDate
		if plumberOutdated || catalogOutdated {
			metrics.OriginOutdated++
		}
	}

	// Return the populated analysis data
	return data, metrics, nil
}

// jobTotals counts the pipeline's jobs, and among them those the project
// declares itself (overridden ones excluded). Hidden jobs are templates, not
// jobs (IsHiddenJob): neither total counts them.
func jobTotals(data *GitlabPipelineOriginData) (total, hardcoded uint) {
	for name := range data.JobMap {
		if !IsHiddenJob(name) {
			total++
		}
	}
	for name, isHardcoded := range data.JobHardcodedMap {
		if isHardcoded && !IsHiddenJob(name) {
			hardcoded++
		}
	}
	return total, hardcoded
}
