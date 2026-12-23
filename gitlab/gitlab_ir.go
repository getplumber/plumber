package gitlab

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v2"

	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/utils"
)

// overridesRegex matches CI/CD keywords that, when redefined on a job
// inherited from an include/component/template, meaningfully override
// the upstream behaviour. Kept in sync with control/utils.go.
var overridesRegex = regexp.MustCompile(`(?i)"(after_script|allow_failure|artifacts|before_script|cache|coverage|dast_configuration|dependencies|environment|identity|image|inherit|interruptible|manual_confirmation|needs|pages|parallel|release|resource_group|retry|rules|script|secrets|services|stage|tags|timeout|trigger|when)":`)

// ToNormalizedPipeline projects the GitLab collector outputs onto a
// provider-agnostic IR. Phase 1b: only the fields required by the first
// rule ported to Rego (image/mutable_tag) are mapped. Additional fields
// (services, includes, branch protection, etc.) will be filled in as
// each rule is migrated.
//
// This function is pure: no I/O, no external state. It is safe to call
// from tests with hand-built fixtures.
func ToNormalizedPipeline(
	projectPath string,
	defaultBranch string,
	ciConfigPath string,
	origin *GitlabPipelineOriginData,
	images *GitlabPipelineImageData,
	protection *GitlabProtectionAnalysisData,
	variables *GitlabVariablesAnalysisData,
	securityPolicy *SecurityPolicyData,
	members *GitlabMembersAnalysisData,
) *ir.NormalizedPipeline {
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitLab,
		ProjectPath:   projectPath,
		DefaultBranch: defaultBranch,
	}

	imagesByJob := indexImagesByJob(images)
	// Includes are built first so jobs sourced from an upstream
	// component / template can inherit their include's source pointer
	// when the job itself has no line in the user's .gitlab-ci.yml.
	pipeline.Includes = buildIncludes(origin, ciConfigPath)
	for _, job := range buildJobs(origin, imagesByJob, ciConfigPath, pipeline.Includes) {
		if IsHiddenJob(job.Name) {
			pipeline.HiddenJobs = append(pipeline.HiddenJobs, job)
			continue
		}
		pipeline.Jobs = append(pipeline.Jobs, job)
	}
	markInheritedRulesOverride(pipeline, origin)
	pipeline.Branches = buildBranches(protection)
	pipeline.MRApprovalRules, pipeline.MRApprovalRulesKnown = buildApprovalRules(protection)
	pipeline.SettingsVariables, pipeline.SettingsVariablesKnown = buildSettingsVariables(variables)
	pipeline.MRApprovalSettings = buildApprovalSettings(protection)
	pipeline.MRSettings = buildMRSettings(protection)
	pipeline.SecurityPolicyProject = buildSecurityPolicyProject(securityPolicy)
	pipeline.ProjectMembers, pipeline.ProjectMembersKnown = buildMemberCounts(members)
	if origin != nil && origin.MergedConf != nil {
		if globals := extractGitLabVariables(origin.MergedConf.GlobalVariables); len(globals) > 0 {
			pipeline.GlobalVariables = globals
		}
	}
	if origin != nil && origin.Conf != nil {
		if globals := extractGitLabVariables(origin.Conf.GlobalVariables); len(globals) > 0 {
			pipeline.LocalGlobalVariables = globals
		}
	}

	return pipeline
}

// markInheritedRulesOverride marks a job as overridden on `rules` when the
// rules it runs with are those of a template it extends, directly or not, and
// the project redefined them there. An override is recorded on the name the
// project wrote, here the template's, which no control about what runs reads;
// without the mark, neutralising a component's scan through its template would
// report nothing (ISSUE-410). The rules must be equal: a job with its own, or
// with those of a nearer template, does not run with the project's.
func markInheritedRulesOverride(pipeline *ir.NormalizedPipeline, origin *GitlabPipelineOriginData) {
	overridden := map[string][]map[string]any{}
	for _, template := range pipeline.HiddenJobs {
		if len(template.Rules) > 0 && slices.Contains(template.OverriddenKeys, "rules") {
			overridden[template.Name] = template.Rules
		}
	}
	if len(overridden) == 0 {
		return
	}
	for i := range pipeline.Jobs {
		job := &pipeline.Jobs[i]
		if slices.Contains(job.OverriddenKeys, "rules") {
			continue
		}
		seen := map[string]bool{}
		for queue := []string{job.Name}; len(queue) > 0; queue = queue[1:] {
			name := queue[0]
			if seen[name] || origin.JobMap[name] == nil {
				continue
			}
			seen[name] = true
			if rules, ok := overridden[name]; ok && reflect.DeepEqual(rules, job.Rules) {
				job.Overridden = true
				job.OverriddenKeys = append(job.OverriddenKeys, "rules")
				break
			}
			queue = append(queue, origin.JobMap[name].Extends...)
		}
	}
}

// buildApprovalRules projects the collected merge-request approval rules
// onto the IR. It reads the same protection collection as buildBranches and
// carries only what the approval-rule controls check: the rule's stable ID
// (stringified — the ISSUE-502 identity subject), its name (messages only),
// how many approvals it requires, and its protected-branch coverage. The
// second return is MRApprovalRulesKnown: false when the listing was
// unreadable (nil protection, or a 403/404 the collector recorded as
// MRApprovalRulesKnown=false), so a control keyed on these rules reports
// not-evaluable rather than a false pass.
func buildApprovalRules(protection *GitlabProtectionAnalysisData) ([]ir.MRApprovalRule, bool) {
	if protection == nil || !protection.MRApprovalRulesKnown {
		return nil, false
	}
	out := make([]ir.MRApprovalRule, 0, len(protection.MRApprovalRules))
	for _, r := range protection.MRApprovalRules {
		if r == nil {
			continue
		}
		out = append(out, ir.MRApprovalRule{
			ID:                            strconv.FormatInt(r.ID, 10),
			Name:                          r.Name,
			ApprovalsRequired:             int(r.ApprovalsRequired),
			AppliesToAllProtectedBranches: r.AppliesToAllProtectedBranches,
			ProtectedBranchCount:          len(r.ProtectedBranches),
		})
	}
	return out, true
}

// buildSettingsVariables projects the collected settings CI/CD variables onto
// the IR, carrying identity and flags only — never the value (per the #370
// variable-sensitivity tiers). The second return is SettingsVariablesKnown:
// false when the listing was unreadable (nil data, or a 401/403 the collector
// recorded as Known=false), so a control keyed on these variables reports
// not-evaluable rather than a false pass.
func buildSettingsVariables(variables *GitlabVariablesAnalysisData) ([]ir.SettingsVariable, bool) {
	if variables == nil {
		return nil, false
	}
	out := make([]ir.SettingsVariable, 0, len(variables.Variables))
	for _, v := range variables.Variables {
		out = append(out, ir.SettingsVariable{
			Name:        v.Name,
			Type:        v.Type,
			Environment: v.Environment,
			Protected:   v.Protected,
			Masked:      v.Masked,
		})
	}
	return out, variables.Known
}

// buildApprovalSettings projects the collected merge-request approval
// settings onto the IR in positive-security form: every boolean reads true
// when the safer choice is in effect, so the polarity GitLab's API uses
// (merge_requests_author_approval is "author CAN approve") is normalized
// here, once, and the Rego rule compares like-for-like. The two reset flags
// collapse into the behaviorWhenCommitIsAdded ladder exactly the way the
// legacy platform derived it (controlGitlabProtectionMRApprovalSettings.go):
// keep when neither flag is set, remove-all when only reset_approvals_on_push
// is, remove-code-owner-approvals whenever selective_code_owner_removals is.
// Returns nil when the settings were not read (nil protection, or the
// 401/403 the collector recorded as a nil MRApprovalSettings), so ISSUE-503
// abstains and reports not-evaluable rather than a false pass.
func buildApprovalSettings(protection *GitlabProtectionAnalysisData) *ir.MRApprovalSettings {
	if protection == nil || protection.MRApprovalSettings == nil {
		return nil
	}
	s := protection.MRApprovalSettings
	behavior := ir.MRApprovalBehaviorKeepApprovals
	switch {
	case s.ResetApprovalsOnPush && !s.SelectiveCodeOwnerRemovals:
		behavior = ir.MRApprovalBehaviorRemoveAllApprovals
	case s.SelectiveCodeOwnerRemovals:
		behavior = ir.MRApprovalBehaviorRemoveCodeOwnerApprovals
	}
	return &ir.MRApprovalSettings{
		PreventApprovalByAuthor:         !s.MergeRequestsAuthorApproval,
		PreventApprovalsByCommitters:    s.MergeRequestsDisableCommittersApproval,
		PreventEditingApprovalRulesInMR: s.DisableOverridingApproversPerMergeRequest,
		RequireReAuthToApprove:          s.RequirePasswordToApprove,
		BehaviorWhenCommitIsAdded:       behavior,
	}
}

// buildMRSettings projects the project-level merge-request/merge settings from
// the collected GitLab project payload onto the IR in raw form, so the
// mergeRequestSettingsMustBeCompliant control (ISSUE-506) can compare each field
// against the configured expectation for exact equality. The enum values
// (MergeMethod, SquashOption) are GitLab typed strings, carried as plain
// strings. Returns nil when the project payload was not read, so the control
// abstains and reports not-evaluable rather than a false pass.
func buildMRSettings(protection *GitlabProtectionAnalysisData) *ir.MRSettings {
	if protection == nil || protection.MRSettings == nil {
		return nil
	}
	p := protection.MRSettings
	var unread []string
	if !protection.PipelinesMustSucceedKnown {
		unread = append(unread, "pipelinesMustSucceed")
	}
	if !protection.AllThreadsMustBeResolvedKnown {
		unread = append(unread, "allThreadsMustBeResolved")
	}
	return &ir.MRSettings{
		UnreadGates:                     unread,
		MergeMethod:                     string(p.MergeMethod),
		SquashOption:                    string(p.SquashOption),
		MergePipelinesEnabled:           p.MergePipelinesEnabled,
		MergeTrainsEnabled:              p.MergeTrainsEnabled,
		AllowMergeOnSkippedPipeline:     p.AllowMergeOnSkippedPipeline,
		ResolveOutdatedDiffDiscussions:  p.ResolveOutdatedDiffDiscussions,
		PrintingMergeRequestLinkEnabled: p.PrintingMergeRequestLinkEnabled,
		RemoveSourceBranchAfterMerge:    p.RemoveSourceBranchAfterMerge,
		PipelinesMustSucceed:            p.OnlyAllowMergeIfPipelineSucceeds,
		AllThreadsMustBeResolved:        p.OnlyAllowMergeIfAllDiscussionsAreResolved,
	}
}

// buildSecurityPolicyProject projects the collected security policy project
// linkage onto the IR. Returns nil when the linkage was not collected (the
// control disabled) so the rule sees no field and abstains. When collected, the
// Known flag carries whether the read was authoritative; a Known projection with
// LinkedProjectID == 0 means "no policy project linked".
func buildSecurityPolicyProject(data *SecurityPolicyData) *ir.SecurityPolicyProjectState {
	if data == nil {
		return nil
	}
	// Read failed (auth error, null project, field unavailable): abstain rather
	// than let an unreadable linkage read as "none linked".
	if !data.Known && data.Project == nil {
		return nil
	}
	state := &ir.SecurityPolicyProjectState{Known: data.Known}
	if data.Project != nil {
		state.LinkedProjectID = data.Project.ID
		state.LinkedProjectPath = data.Project.FullPath
	}
	return state
}

// buildMemberCounts projects the members collection onto the IR. The second
// return is ProjectMembersKnown: false when the collection did not run or
// the listing was not read authoritatively, in which case no counts are
// projected at all, so the quota rule abstains rather than judging zeros.
func buildMemberCounts(members *GitlabMembersAnalysisData) (*ir.MemberCounts, bool) {
	if members == nil || !members.Known {
		return nil, false
	}
	return &ir.MemberCounts{
		Owners:      members.Counts.Owners,
		Maintainers: members.Counts.Maintainers,
		Developers:  members.Counts.Developers,
		Total:       members.Counts.Total,
	}, true
}

// buildBranches flattens the GitLab protection API response into
// ir.Branch entries. Each repository branch is matched against the
// declared protection patterns; when a pattern matches, its settings
// are attached so policies can reason about them.
func buildBranches(protection *GitlabProtectionAnalysisData) []ir.Branch {
	if protection == nil || len(protection.Branches) == 0 {
		return nil
	}
	out := make([]ir.Branch, 0, len(protection.Branches))
	for _, name := range protection.Branches {
		// GitLab's protected_branches API returns force-push +
		// code-owner-approval + access levels in the same payload as
		// the listing, so any branch we surface here has authoritative
		// detail data. ProtectionDetailsKnown=true unconditionally on
		// this provider; the field exists for the GitHub asymmetry.
		branch := ir.Branch{Name: name, ProtectionDetailsKnown: true}
		for i := range protection.BranchProtections {
			p := &protection.BranchProtections[i]
			if !BranchMatchesPattern(p.ProtectionPattern, name) {
				continue
			}
			branch.Protected = true
			branch.ProtectionPattern = p.ProtectionPattern
			branch.AllowForcePush = p.AllowForcePush
			branch.CodeOwnerApprovalRequired = p.CodeOwnerApprovalRequired
			// GitLab serialises the access lists as arrays of role
			// entries. The scalar `MinXxxAccessLevel` field on the
			// upstream model stays zero because no API path populates
			// it; reduce the arrays to a single int — the minimum
			// access level required — so policies and consumers see
			// the effective bar v0.2.x reported.
			branch.MinPushAccessLevel = _minAccessLevel(p.PushAccessLevels)
			branch.MinMergeAccessLevel = _minAccessLevel(p.MergeAccessLevels)
			break
		}
		out = append(out, branch)
	}
	return out
}

// _minAccessLevel returns the smallest accessLevel found in the list,
// matching how GitLab itself surfaces the "minimum required level"
// for push or merge rules. Returns 0 when the list is empty.
func _minAccessLevel(levels []BranchProtectionAccessLevel) int {
	min := 0
	for i, l := range levels {
		if i == 0 || l.AccessLevel < min {
			min = l.AccessLevel
		}
	}
	return min
}

// buildIncludes flattens pipelineOriginData.Origins into a list of
// ir.Include entries. The Ref field carries the version the project
// currently pins the include to; Current carries the upstream latest
// version resolved by the collector (or empty if no Plumber metadata
// is available for this origin). Path/AltPath expose normalized forms
// for policy-side comparison, and OverriddenJobs enumerates the jobs
// redefined locally with forbidden CI/CD keys.
func buildIncludes(origin *GitlabPipelineOriginData, ciConfigPath string) []ir.Include {
	if origin == nil || len(origin.Origins) == 0 {
		return nil
	}
	// Pre-index the user's CI YAML so each include can be tied back to
	// the line that introduced it. Top-level includes get a precise
	// pointer; nested ones (transitively pulled in by another include)
	// don't appear in the user's file and stay file/line-less.
	includeLines := scanGitLabIncludeLines(origin.ConfString)
	out := make([]ir.Include, 0, len(origin.Origins))
	for i := range origin.Origins {
		o := &origin.Origins[i]
		inc := ir.Include{
			Kind:           o.OriginType,
			Source:         o.GitlabIncludeOrigin.Location,
			Ref:            o.Version,
			Project:        o.GitlabIncludeOrigin.Project,
			Current:        o.PlumberOrigin.LatestVersion,
			Nested:         o.Nested,
			ComponentName:  o.GitlabComponent.ComponentName,
			RefIsAmbiguous: o.RefIsAmbiguous,
			OriginHash:     o.OriginHash,
		}
		if inc.Source == "" && o.GitlabComponent.ComponentIncludePath != "" {
			inc.Source = o.GitlabComponent.ComponentIncludePath
		}
		if inc.Current == "" && o.GitlabComponent.ComponentLatestVersion != "" {
			inc.Current = o.GitlabComponent.ComponentLatestVersion
		}
		if inc.Source != "" {
			inc.Path = utils.CleanOriginPath(inc.Source)
			// Template matching also accepts the extension-less form.
			trimmed := strings.TrimSuffix(inc.Path, ".yml")
			trimmed = strings.TrimSuffix(trimmed, ".yaml")
			if trimmed != inc.Path {
				inc.AltPath = trimmed
			}
		}
		if o.FromPlumber && o.PlumberOrigin.Path != "" && o.PlumberOrigin.Path != inc.Path {
			// Plumber-augmented templates carry an authoritative path
			// that differs from the raw GitLab include location.
			if inc.Path == "" {
				inc.Path = o.PlumberOrigin.Path
			} else if inc.AltPath == "" || inc.AltPath == inc.Path {
				inc.AltPath = o.PlumberOrigin.Path
			}
		}
		if o.FromPlumber && o.PlumberOrigin.Path != "" {
			// The template's own identity, independent of Path/AltPath: a
			// template repository can tag a file under a name that has
			// nothing to do with its file location (a template "gitleaks"
			// served from jobs/gitleaks/gitleaks.yml, say), in which case
			// the block above never reaches it. Always exposed alongside
			// the file-location forms rather than instead of them, so a
			// policy can match on either.
			inc.TemplatePath = o.PlumberOrigin.Path
		}
		inc.OverriddenJobs = CollectOverriddenJobs(o, origin)
		inc.OverrideFingerprint = ir.OverrideFingerprint(inc.OverriddenJobs)
		// Attach the source-file pointer last so it covers Source,
		// ComponentName, and the Plumber-augmented Path candidate.
		if !inc.Nested {
			if line := matchIncludeLine(inc, includeLines); line > 0 {
				inc.OriginFile = ciConfigPath
				inc.OriginLine = line
			}
		}
		out = append(out, inc)
	}
	return out
}

// scanGitLabIncludeLines walks the raw `.gitlab-ci.yml` and returns
// every line that lives inside the top-level `include:` block. The
// result is keyed by line text (trimmed) so callers can match an
// include's known source against the line that introduced it. This is
// a lightweight scanner, not a full YAML parser — adequate because we
// only need to find which one-of-N `include:` entries a given source
// was written on.
func scanGitLabIncludeLines(raw string) map[int]string {
	out := map[int]string{}
	if raw == "" {
		return out
	}
	inInclude := false
	includeIndent := -1
	for i, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		stripped := strings.TrimLeft(trimmed, " \t")
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := len(trimmed) - len(stripped)
		if !inInclude {
			if indent == 0 && (stripped == "include:" || strings.HasPrefix(stripped, "include:")) {
				inInclude = true
				includeIndent = 0
			}
			continue
		}
		// We are inside the include block. A top-level YAML key
		// (column 0) that is not "include:" ends the block.
		if indent <= includeIndent && stripped != "include:" {
			inInclude = false
			continue
		}
		out[i+1] = stripped
	}
	return out
}

// matchIncludeLine returns the 1-based line number from includeLines
// whose text references the include's source/component/path. Longer
// candidates are matched first so a project include of
// `group/sub/proj` does not steal a line that names `sub/proj`. Returns
// 0 when no candidate is found.
func matchIncludeLine(inc ir.Include, includeLines map[int]string) int {
	candidates := []string{inc.Source, inc.ComponentName, inc.Path, inc.AltPath}
	sort.SliceStable(candidates, func(i, j int) bool {
		return len(candidates[i]) > len(candidates[j])
	})
	// Scan in line order so the first include written wins when two
	// candidates would each match the same line.
	keys := make([]int, 0, len(includeLines))
	for k := range includeLines {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, c := range candidates {
		if c == "" {
			continue
		}
		for _, k := range keys {
			if strings.Contains(includeLines[k], c) {
				return k
			}
		}
	}
	return 0
}

// indexIncludeLineByJob walks origin.Origins (the raw provenance the
// collector built before flattening) and returns a map from job name
// to the line number of the include directive that pulled the job
// in. Lookup proceeds via the OriginHash carried on both the
// origin-side record and the ir.Include — that ties the two
// representations together without us having to re-derive the match
// from string-equal source paths.
func indexIncludeLineByJob(origin *GitlabPipelineOriginData, includes []ir.Include) map[string]int {
	if origin == nil || len(origin.Origins) == 0 || len(includes) == 0 {
		return nil
	}
	lineByHash := make(map[uint64]int, len(includes))
	for _, inc := range includes {
		if inc.OriginLine > 0 && inc.OriginHash != 0 {
			lineByHash[inc.OriginHash] = inc.OriginLine
		}
	}
	if len(lineByHash) == 0 {
		return nil
	}
	out := map[string]int{}
	for i := range origin.Origins {
		o := &origin.Origins[i]
		line, ok := lineByHash[o.OriginHash]
		if !ok || line == 0 {
			continue
		}
		for _, j := range o.Jobs {
			if j.Name == "" {
				continue
			}
			if _, seen := out[j.Name]; seen {
				continue
			}
			out[j.Name] = line
		}
	}
	return out
}

// CollectOverriddenJobs returns the jobs inherited from origin that were
// locally redefined with forbidden CI/CD keys. The IR uses it to expose
// override metadata to Rego policies; the PBOM generator reuses it so
// both paths share the same rule for what counts as an override.
func CollectOverriddenJobs(o *GitlabPipelineOriginDataFull, data *GitlabPipelineOriginData) []ir.OverriddenJob {
	if o == nil || data == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []ir.OverriddenJob
	for _, job := range o.Jobs {
		if !job.IsOverridden || seen[job.Name] {
			continue
		}
		seen[job.Name] = true
		keys, block := forbiddenOverrides(data.JobHardcodedContent[job.Name])
		if len(keys) == 0 {
			continue
		}
		out = append(out, ir.OverriddenJob{Name: job.Name, Keys: keys, Values: block})
	}
	return out
}

// forbiddenOverrides returns the forbidden CI/CD keys the job redefines
// and the local job block itself. The key match runs over the whole
// marshalled job, so a keyword nested inside another key (for instance
// "when" inside "rules", or "image" inside "variables") is reported too.
//
// The block is returned whole, not reduced to the matched keys: it feeds
// the override fingerprint, which must move on ANY change to the
// overriding job, whether or not the changed value sits behind a matched
// keyword at the job's top level. Keys stays the regex-derived list, and
// it is the only part of this that a finding ever shows.
func forbiddenOverrides(job interface{}) ([]string, map[string]any) {
	if job == nil {
		return nil, nil
	}
	serializable := convertOverrideSerializable(job)
	jobJSON, err := json.Marshal(serializable)
	if err != nil {
		return nil, nil
	}
	matches := overridesRegex.FindAllSubmatch(jobJSON, -1)
	if len(matches) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool)
	var keys []string
	for _, m := range matches {
		key := string(m[1])
		if seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}
	// convertOverrideSerializable already built a fresh, JSON-ready copy,
	// so handing it out shares nothing with the collector's own data.
	block, _ := serializable.(map[string]any)
	return keys, block
}

func convertOverrideSerializable(input interface{}) interface{} {
	switch v := input.(type) {
	case map[interface{}]interface{}:
		result := make(map[string]interface{}, len(v))
		for key, value := range v {
			keyStr, ok := key.(string)
			if !ok {
				keyStr = fmt.Sprintf("%v", key)
			}
			result[keyStr] = convertOverrideSerializable(value)
		}
		return result
	case map[string]interface{}:
		result := make(map[string]interface{}, len(v))
		for key, value := range v {
			result[key] = convertOverrideSerializable(value)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, item := range v {
			result[i] = convertOverrideSerializable(item)
		}
		return result
	default:
		return v
	}
}

func indexImagesByJob(images *GitlabPipelineImageData) map[string]ir.Image {
	if images == nil {
		return nil
	}
	out := make(map[string]ir.Image, len(images.Images))
	for _, info := range images.Images {
		out[info.Job] = imageFromInfo(info)
	}
	return out
}

func imageFromInfo(info GitlabPipelineImageInfo) ir.Image {
	// info.Link may be "registry/name:tag" or "registry/name@sha256:..."
	// info.Tag / info.Registry are already split by the collector.
	img := ir.Image{
		Name:       info.Name,
		Tag:        info.Tag,
		Registry:   info.Registry,
		Unresolved: info.Unresolved,
	}
	if idx := strings.Index(info.Link, "@"); idx >= 0 {
		img.Digest = info.Link[idx+1:]
	}
	return img
}

// IsHiddenJob reports whether a key of a GitLab CI configuration names a
// hidden job: GitLab never runs a job whose name starts with a dot, it only
// serves as a template for `extends` and `!reference`, both resolved into the
// visible job before the merged configuration is returned.
func IsHiddenJob(name string) bool { return strings.HasPrefix(name, ".") }

func buildJobs(origin *GitlabPipelineOriginData, imagesByJob map[string]ir.Image, ciConfigPath string, includes []ir.Include) []ir.Job {
	if origin == nil || len(origin.JobMap) == 0 {
		return nil
	}
	// The raw CI YAML carries only the root-file job headers; jobs
	// pulled in via include/component are not in there, so we map
	// them back to the include directive that introduced them and
	// borrow that line. Hardcoded jobs (declared directly in the
	// user's .gitlab-ci.yml) get their own header line. Net effect:
	// every finding has a clickable pointer into the user's file.
	lineByJob := scanGitLabJobLines(origin.ConfString)
	originKindByJob := indexJobOriginKind(origin)
	originIncludeByJob := indexJobOriginInclude(origin)
	overrideKeysByJob := indexOverrideKeys(origin)
	includeLineByJob := indexIncludeLineByJob(origin, includes)
	jobs := make([]ir.Job, 0, len(origin.JobMap))
	for name, data := range origin.JobMap {
		if data == nil {
			continue
		}
		job := ir.Job{Name: name}
		if img, ok := imagesByJob[name]; ok {
			job.Image = &img
		}
		switch {
		case origin.JobHardcodedMap != nil && origin.JobHardcodedMap[name]:
			job.OriginKind = "hardcoded"
		case originKindByJob[name] != "":
			job.OriginKind = originKindByJob[name]
		}
		if origin.JobHardcodedMap == nil || !origin.JobHardcodedMap[name] {
			job.OriginInclude = originIncludeByJob[name]
		}
		if data.IsOverridden {
			job.Overridden = true
			if keys := overrideKeysByJob[name]; len(keys) > 0 {
				job.OverriddenKeys = keys
			}
		}
		if line, ok := lineByJob[name]; ok {
			job.OriginFile = ciConfigPath
			job.OriginLine = line
		} else if line, ok := includeLineByJob[name]; ok && line > 0 {
			// Job came from an include / component / template. The
			// upstream file isn't part of the user's repo, so the
			// most useful pointer is the include directive in the
			// user's .gitlab-ci.yml that pulled the job in.
			job.OriginFile = ciConfigPath
			job.OriginLine = line
		}
		enrichFromMergedConf(&job, name, origin.MergedConf)
		enrichLocalVariables(&job, name, origin.Conf)
		jobs = append(jobs, job)
	}
	// Deterministic order so the IR (and downstream findings) do not
	// depend on Go's randomized map iteration.
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].Name < jobs[j].Name })
	return jobs
}

// scanGitLabJobLines returns a map from top-level job name to its
// 1-based line number in raw. Job headers are lines that start in
// column 1 with `<name>:`, a hidden job's leading dot included. Reserved GitLab keys (stages, variables,
// include, workflow, default, image, services, before_script,
// after_script, cache) are skipped. Anchors, YAML refs and nested
// jobs are not modeled — this is a lightweight hint, not a parser.
func scanGitLabJobLines(raw string) map[string]int {
	out := map[string]int{}
	if raw == "" {
		return out
	}
	reserved := map[string]struct{}{
		"stages": {}, "variables": {}, "default": {}, "include": {},
		"workflow": {}, "image": {}, "services": {}, "before_script": {},
		"after_script": {}, "cache": {},
	}
	header := regexp.MustCompile(`^(\.?[A-Za-z_][A-Za-z0-9_.:-]*)\s*:\s*(#.*)?$`)
	for i, line := range strings.Split(raw, "\n") {
		m := header.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		if _, skip := reserved[name]; skip {
			continue
		}
		if _, seen := out[name]; seen {
			continue
		}
		out[name] = i + 1
	}
	return out
}

// indexOverrideKeys returns a map of job name -> list of CI/CD keys
// the project redefined when overriding an upstream definition.
// Reuses CollectOverriddenJobs so the IR's per-job marker stays in
// sync with the PBOM's "overriddenKeys" surface — both paths share
// one definition of "what counts as an override".
func indexOverrideKeys(origin *GitlabPipelineOriginData) map[string][]string {
	if origin == nil {
		return nil
	}
	out := make(map[string][]string)
	for i := range origin.Origins {
		o := &origin.Origins[i]
		for _, ov := range CollectOverriddenJobs(o, origin) {
			if _, seen := out[ov.Name]; seen {
				continue
			}
			out[ov.Name] = ov.Keys
		}
	}
	return out
}

// indexJobOriginKind walks origin.Origins and returns a map of job
// name -> origin type ("component", "template", "local", "remote",
// "project"). Plumber tracks how each job entered the merged config;
// rules that should not punish projects for using upstream catalogs
// (e.g. job_variable_override) consult this map to skip imported
// jobs. Hardcoded jobs are handled via JobHardcodedMap and stay
// out of this index.
func indexJobOriginKind(origin *GitlabPipelineOriginData) map[string]string {
	if origin == nil || len(origin.Origins) == 0 {
		return nil
	}
	out := make(map[string]string)
	for i := range origin.Origins {
		o := &origin.Origins[i]
		for _, job := range o.Jobs {
			if _, seen := out[job.Name]; seen {
				continue
			}
			out[job.Name] = o.OriginType
		}
	}
	return out
}

// indexJobOriginInclude walks origin.Origins like indexJobOriginKind and returns a map of
// job name -> the identity of the include that defined it: the include's Source, or its
// Path when Source is empty, computed exactly as buildIncludes computes them so the value
// equals the matching ir.Include's Source or Path. A job listed by several origins keeps the
// first.
func indexJobOriginInclude(origin *GitlabPipelineOriginData) map[string]string {
	if origin == nil || len(origin.Origins) == 0 {
		return nil
	}
	out := make(map[string]string)
	for i := range origin.Origins {
		o := &origin.Origins[i]
		id := originIncludeIdentity(o)
		if id == "" {
			continue
		}
		for _, job := range o.Jobs {
			if job.Name == "" {
				continue
			}
			if _, seen := out[job.Name]; seen {
				continue
			}
			out[job.Name] = id
		}
	}
	return out
}

// originIncludeIdentity is the Source buildIncludes gives this origin's include (the
// include location, else the component include path), or, when that is empty, the Path it
// falls back to (the Plumber template path).
func originIncludeIdentity(o *GitlabPipelineOriginDataFull) string {
	if o.GitlabIncludeOrigin.Location != "" {
		return o.GitlabIncludeOrigin.Location
	}
	if o.GitlabComponent.ComponentIncludePath != "" {
		return o.GitlabComponent.ComponentIncludePath
	}
	if o.FromPlumber {
		return o.PlumberOrigin.Path
	}
	return ""
}

// enrichLocalVariables sets job.LocalVariables to the variables block
// authored directly in the project's CI file. Read from the raw,
// pre-merge conf so upstream-component / template-defined variables
// stay out: that distinction is what variable-override policies
// (ISSUE-205) need to avoid punishing projects for variables their
// catalogs already ship. When the project did not declare a local
// `variables:` block on this job (or did not redeclare the job at
// all), the field is left nil.
func enrichLocalVariables(job *ir.Job, name string, conf *GitlabCIConf) {
	if conf == nil {
		return
	}
	rawJob, ok := conf.GitlabJobs[name]
	if !ok {
		return
	}
	data, err := yaml.Marshal(rawJob)
	if err != nil {
		return
	}
	var parsed GitlabJob
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return
	}
	if vars := extractGitLabVariables(parsed.Variables); len(vars) > 0 {
		job.LocalVariables = vars
	}
}

// enrichFromMergedConf harvests the GitLab CI merged configuration to
// populate job.Services, job.Variables and job.Scripts. The merged
// conf holds each job as an opaque interface{}; we YAML-round-trip it
// into GitlabJob so we can read the typed fields.
func enrichFromMergedConf(job *ir.Job, name string, conf *GitlabCIConf) {
	if conf == nil {
		return
	}
	rawJob, ok := conf.GitlabJobs[name]
	if !ok {
		return
	}
	data, err := yaml.Marshal(rawJob)
	if err != nil {
		return
	}
	var parsed GitlabJob
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return
	}
	if svc := extractGitLabServices(parsed.Services); len(svc) > 0 {
		job.Services = svc
	}
	if tags := extractGitLabTags(jobTags(parsed, conf)); len(tags) > 0 {
		job.Tags = tags
	}
	job.Keywords = jobKeywords(rawJob)
	job.RunnerMatrix = runnerMatrix(job.Tags, parsed.Parallel)
	if vars := extractGitLabVariables(parsed.Variables); len(vars) > 0 {
		job.Variables = vars
	}
	// Concatenate `before_script`, `script` and `after_script` so
	// every shell line — including hooks — is visible to scripts-
	// scanning rules. The runtime executes all three blocks in the
	// same shell context, which is also where shell-reparse and
	// variable-injection patterns live. Track the source block per
	// line so policies can echo it back in their findings.
	var scripts []string
	var blocks []string
	for _, pair := range []struct {
		name string
		raw  any
	}{
		{"before_script", parsed.BeforeScript},
		{"script", parsed.Script},
		{"after_script", parsed.AfterScript},
	} {
		for _, line := range extractGitLabScripts(pair.raw) {
			scripts = append(scripts, line)
			blocks = append(blocks, pair.name)
		}
	}
	if len(scripts) > 0 {
		job.Scripts = scripts
		job.ScriptBlocks = blocks
	}
	if af, ok := parsed.AllowFailure.(bool); ok {
		job.AllowFailure = af
	}
	if w, ok := parsed.When.(string); ok {
		job.When = w
	}
	if rules := extractGitLabRules(parsed.Rules); len(rules) > 0 {
		job.Rules = rules
	}
	if only := extractGitLabOnlyExcept(parsed.Only); len(only) > 0 {
		job.Only = only
	}
	if except := extractGitLabOnlyExcept(parsed.Except); len(except) > 0 {
		job.Except = except
	}
	job.Needs = gitlabNeeds(parsed.Needs)
	job.Caches = gitlabCaches(jobCache(parsed, conf))
	job.Artifacts = gitlabArtifacts(name, parsed.Artifacts, parsed.Needs, parsed.Dependencies)
	job.ReportTypes = gitlabReportTypes(parsed.Artifacts)
	if job.Environment == "" {
		job.Environment = gitlabEnvironmentName(parsed.Environment)
	}
	if fns := extractGitLabRunSteps(parsed.Run); len(fns) > 0 {
		job.Functions = fns
	}
}

// extractGitLabRules normalises the polymorphic `rules:` block into a
// slice of {key: any} maps. yaml.v2 nests as map[interface{}]any
// while v3 uses map[string]any; convert recursively to the latter so
// the IR can be JSON-marshalled (Go's json package refuses non-string
// map keys) and policies see a single shape.
func extractGitLabRules(v any) []map[string]any {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, entry := range list {
		if m, ok := NormalizeYAMLValue(entry).(map[string]any); ok && len(m) > 0 {
			out = append(out, m)
		}
	}
	return out
}

// extractGitLabOnlyExcept normalises the polymorphic legacy only:/except:
// block (gitlab/models.go GitlabJob.Only/Except) into a flat list of string
// refs. A list of strings passes through as-is; the map form
// ({refs: [...], variables: [...], changes: [...]}) flattens to its refs
// list, since the variables/changes conditions cannot be decided
// statically and are dropped.
func extractGitLabOnlyExcept(v any) []string {
	if m, ok := NormalizeYAMLValue(v).(map[string]any); ok {
		return extractGitLabOnlyExcept(m["refs"])
	}
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// NormalizeYAMLValue recursively rewrites a value decoded by yaml.v2 into a
// JSON-encodable one: every map[interface{}]interface{} becomes a
// map[string]any (a non-string key is rendered with fmt.Sprint, so a bare
// `on:` or `1:` key survives as "true" or "1" rather than being dropped),
// nested maps and slices are walked, scalars pass through. It is the one
// shared implementation for every place that hands yaml.v2 output to a JSON
// encoder or to the Rego engine.
func NormalizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[interface{}]interface{}:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = NormalizeYAMLValue(val)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = NormalizeYAMLValue(val)
		}
		return out
	case []interface{}:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = NormalizeYAMLValue(item)
		}
		return out
	}
	return v
}

// extractGitLabServices normalizes the polymorphic services: block
// (list of strings, list of {name: …} maps) into a flat list of
// ir.Image entries.
func extractGitLabServices(v any) []ir.Image {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]ir.Image, 0, len(list))
	for _, item := range list {
		switch s := item.(type) {
		case string:
			out = append(out, splitServiceRef(s))
		case map[any]any:
			if name, ok := s["name"].(string); ok {
				out = append(out, splitServiceRef(name))
			}
		}
	}
	return out
}

// extractGitLabTags normalizes the polymorphic `tags:` keyword into the
// sorted, de-duplicated runner-tag list the pipeline model carries.
//
// GitLab documents a list of strings, and real pipelines also reach here with
// a bare string (a single tag written without a dash) or a list holding a
// non-string entry (an anchor a merge left behind). Nothing is invented for
// those: a non-string entry is skipped and the rest of the list still counts,
// because dropping the whole keyword would understate what the job asked for.
// Entries are trimmed and blanks dropped, so a trailing space never becomes a
// second runner tag on the dependencies graph.
func extractGitLabTags(v any) []string {
	var raw []string
	switch t := v.(type) {
	case string:
		raw = []string{t}
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			}
		}
	default:
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// extractGitLabRunSteps normalizes the polymorphic `run:` block (list of
// {name, func, step, inputs, env} maps) into a flat list of ir.Function
// entries. `func:` is the current keyword; `step:` is the deprecated
// alias GitLab renamed away from (docs.gitlab.com/ci/functions) — using
// it marks the function Deprecated regardless of its trust status. A
// string Ref is stored exactly as parsed, with no variable substitution;
// a structured (map) reference goes through functionRefFromMap. A step
// that names a function in any shape is never dropped: an unreadable one
// is kept as Kind "unknown" so the trust check fails closed on it.
func extractGitLabRunSteps(v any) []ir.Function {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]ir.Function, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[any]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		raw, usedDeprecatedKey := m["func"], false
		if isEmptyFunctionValue(raw) {
			raw, usedDeprecatedKey = m["step"], true
		}
		if isEmptyFunctionValue(raw) {
			continue
		}
		var ref, kind string
		var deprecatedForm bool
		if s, ok := raw.(string); ok {
			ref = s
			kind, deprecatedForm = classifyFunctionRef(ref)
		} else {
			ref, kind, deprecatedForm = functionRefFromMap(raw)
		}
		out = append(out, ir.Function{
			Name:       name,
			Ref:        ref,
			Kind:       kind,
			Deprecated: usedDeprecatedKey || deprecatedForm,
		})
	}
	return out
}

// isEmptyFunctionValue reports whether a `func:`/`step:` value names no
// function at all (key absent, null, or an empty string).
func isEmptyFunctionValue(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && s == ""
}

// functionRefFromMap normalizes the structured `func:` forms the GitLab CI
// schema accepts (stepGitReference / stepOciReference). The long-form git
// reference,
//
//	func:
//	  git:
//	    url: gitlab.com/funcs/my-git-repo
//	    rev: main
//	    dir: my-functions/sub-directory  # optional
//	    file: my-func.yml                # optional
//
// is rewritten to the equivalent string form
// (<url>[/-/<dir>[/<file>]]@<rev>, Kind "git", deprecated), and the
// long-form OCI reference,
//
//	func:
//	  oci:
//	    registry: registry.gitlab.com
//	    repository: my-group/my-project/echo
//	    tag: "1.0.0"
//	    dir: my_steps/hello_world  # optional
//	    file: func.yml             # optional
//
// to <registry>/<repository>:<tag> (Kind "oci"), so the trust check
// compares its host and path exactly as it does for the short forms.
// Any other shape — an unknown key, a map missing a required field, a
// non-map value — yields Kind "unknown" with the value rendered as
// sorted-key JSON: it can never match a trusted host or pattern, so the
// policy fails closed instead of skipping the step.
func functionRefFromMap(v any) (ref, kind string, deprecated bool) {
	if m, ok := NormalizeYAMLValue(v).(map[string]any); ok && len(m) == 1 {
		if git, ok := m["git"].(map[string]any); ok {
			url, _ := git["url"].(string)
			rev := fmt.Sprint(git["rev"])
			if url != "" && git["rev"] != nil && rev != "" {
				ref = stripURLSchemeAndCredentials(url)
				if dir, _ := git["dir"].(string); dir != "" {
					ref += "/-/" + strings.Trim(dir, "/")
					if file, _ := git["file"].(string); file != "" {
						ref += "/" + file
					}
				} else if file, _ := git["file"].(string); file != "" {
					ref += "/-/" + file
				}
				return ref + "@" + rev, "git", true
			}
		}
		if oci, ok := m["oci"].(map[string]any); ok {
			registry, _ := oci["registry"].(string)
			repository, _ := oci["repository"].(string)
			registry = strings.TrimSuffix(strings.TrimSpace(registry), "/")
			repository = strings.Trim(strings.TrimSpace(repository), "/")
			tag := ""
			if oci["tag"] != nil {
				tag = fmt.Sprint(oci["tag"])
			}
			if registry != "" && repository != "" && tag != "" {
				return registry + "/" + repository + ":" + tag, "oci", false
			}
		}
	}
	rendered, err := json.Marshal(NormalizeYAMLValue(v))
	if err != nil {
		rendered = []byte(fmt.Sprint(v))
	}
	return string(rendered), "unknown", false
}

// stripURLSchemeAndCredentials turns a git URL into the host/path form the
// string reference uses: "https://user:token@gitlab.com/g/p.git" and
// "gitlab.com/g/p" both become "gitlab.com/g/p". The credentials are
// dropped so the host comparison sees the real host, not the userinfo.
func stripURLSchemeAndCredentials(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if slash := strings.Index(s, "/"); slash >= 0 {
		if at := strings.LastIndex(s[:slash], "@"); at >= 0 {
			s = s[at+1:]
		}
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	return s
}

// classifyFunctionRef reports the reference form of a GitLab Function
// `func:`/`step:` value. "local" refs (relative or absolute filesystem
// paths) are same-repo and carry no supply-chain concern, nor do
// "builtin" refs (builtin://...), which ship inside the runner. "oci" refs
// (registry/path:tag or a @sha256: digest) are the supported form.
// Anything else containing "@" is the deprecated git-repository
// loading form (host/path@ref, no OCI tag) — GitLab plans to remove
// support for it in favor of OCI registry refs.
func classifyFunctionRef(ref string) (kind string, deprecated bool) {
	switch {
	case strings.HasPrefix(ref, "./"), strings.HasPrefix(ref, "../"), strings.HasPrefix(ref, "/"):
		return "local", false
	case strings.HasPrefix(ref, "builtin://"):
		return "builtin", false
	case strings.Contains(ref, "@sha256:"):
		return "oci", false
	}
	last := ref
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		last = ref[i+1:]
	}
	if strings.Contains(last, ":") {
		return "oci", false
	}
	if strings.Contains(ref, "@") {
		return "git", true
	}
	return "oci", false
}

// extractGitLabVariables collapses the YAML-typed variables map into a
// string→string map so Rego sees everything as plain strings.
func extractGitLabVariables(v map[string]any) map[string]string {
	if len(v) == 0 {
		return nil
	}
	out := make(map[string]string, len(v))
	for k, val := range v {
		out[k] = fmt.Sprintf("%v", val)
	}
	return out
}

// extractGitLabScripts flattens the polymorphic `script:` block (can
// be a single string or a list) into a list of script lines.
func extractGitLabScripts(v any) []string {
	switch s := v.(type) {
	case string:
		return []string{s}
	case []any:
		out := make([]string, 0, len(s))
		for _, line := range s {
			if str, ok := line.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

// splitServiceRef parses a service reference "[registry/]name[:tag][@digest]".
// The digest is taken off first and kept as Digest; the tag colon is the
// last one after the last `/`, so a registry port (`host:5000/docker:dind`)
// is not read as a tag. The tag stays when a digest is present: the
// Docker-in-Docker rule decides on it, and `docker:27-dind@sha256:<hex>`
// runs the same dind daemon as `docker:27-dind` (#662). Before, the
// reference was cut at its last colon, which with a digest is the one in
// `sha256:<hex>`, so the service was named `docker:27-dind@sha256`.
func splitServiceRef(ref string) ir.Image {
	var img ir.Image
	if at := strings.Index(ref, "@"); at >= 0 {
		img.Digest = ref[at+1:]
		ref = ref[:at]
	}
	if idx := strings.LastIndex(ref, ":"); idx > 0 && idx > strings.LastIndex(ref, "/") {
		img.Name, img.Tag = ref[:idx], ref[idx+1:]
	} else {
		img.Name = ref
	}
	return img
}

// yamlMap converts a map decoded by yaml.v2 (map[any]any) or already in
// map[string]any form into map[string]any, recursing into nested maps and
// slices. It is a tiny wrapper over NormalizeYAMLValue, the one shared
// implementation for every place that hands yaml.v2 output to a JSON
// encoder or to the Rego engine; non-map input (including nil) yields a
// nil map.
func yamlMap(v any) map[string]any {
	m, _ := NormalizeYAMLValue(v).(map[string]any)
	return m
}

// gitlabNeeds reads needs: in both forms GitLab accepts, a list of job names
// or a list of {job: name, ...} maps. An entry carrying a project: or
// pipeline: key is a cross-project or parent-pipeline need, not a local job,
// and is skipped.
func gitlabNeeds(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range items {
		switch x := item.(type) {
		case string:
			out = append(out, x)
		default:
			if m := yamlMap(item); m != nil {
				if _, ok := m["project"]; ok {
					continue
				}
				if _, ok := m["pipeline"]; ok {
					continue
				}
				if job, ok := m["job"].(string); ok {
					out = append(out, job)
				}
			}
		}
	}
	return out
}

// jobCache is the cache: a job runs with. Its own cache: wins, including the
// empty list GitLab documents for "no cache in this job". A job that declares
// none inherits the one under default:, or the deprecated top-level cache:
// when default: has none, unless its inherit: default: is false or a list
// that does not name cache. GitLab's merged configuration leaves default:
// where it was written instead of copying it into every job, so without
// this a cache configured once for the whole pipeline would be invisible.
func jobCache(job GitlabJob, conf *GitlabCIConf) any {
	if job.Cache != nil {
		return job.Cache
	}
	if !inheritsDefault(job.Inherit, "cache") {
		return nil
	}
	if conf.Default.Cache != nil {
		return conf.Default.Cache
	}
	return conf.Cache
}

// jobTags is the tags: a job runs with: its own, including an empty list,
// else the ones under default: unless its inherit: turns them off. Like
// cache:, GitLab's merged configuration leaves default: where it was
// written, so without this a runner tag set once for the whole pipeline
// would be invisible.
func jobTags(job GitlabJob, conf *GitlabCIConf) any {
	if job.Tags != nil || !inheritsDefault(job.Inherit, "tags") {
		return job.Tags
	}
	return conf.Default.Tags
}

// jobKeywords names the keywords of a job's own merged block, sorted. A
// keyword it inherits from default: is left out: default: reaches every job,
// so an id_tokens set once there tells nothing about what one job does (the
// GitHub side reads a job's own permissions block for the same reason).
func jobKeywords(raw any) []string {
	own := yamlMap(raw)
	out := make([]string, 0, len(own))
	for k := range own {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// inheritsDefault reads a job's inherit: block for one default: keyword:
// inherited unless inherit: default: is false, or is a list that does not
// name the keyword.
func inheritsDefault(inherit any, keyword string) bool {
	m := yamlMap(inherit)
	if m == nil {
		return true
	}
	switch d := m["default"].(type) {
	case bool:
		return d
	case []any:
		for _, k := range anyStrings(d) {
			if k == keyword {
				return true
			}
		}
		return false
	}
	return true
}

// gitlabCaches reads cache: as one map or a list of maps. policy pull is a
// restore, push a save, pull-push (the default) both.
func gitlabCaches(v any) []ir.CacheRef {
	var entries []map[string]any
	switch x := v.(type) {
	case map[string]any:
		entries = append(entries, x)
	case map[any]any:
		entries = append(entries, yamlMap(x))
	case []any:
		for _, item := range x {
			if m := yamlMap(item); m != nil {
				entries = append(entries, m)
			}
		}
	}
	var out []ir.CacheRef
	for _, m := range entries {
		ref := ir.CacheRef{Paths: anyStrings(m["paths"]), Mode: "both"}
		if keyVal := yamlMap(m["key"]); keyVal != nil {
			ref.Key = "files:" + strings.Join(anyStrings(keyVal["files"]), ",")
		} else if keyStr, ok := m["key"].(string); ok {
			ref.Key = keyStr
		}
		switch m["policy"] {
		case "pull":
			ref.Mode = "restore"
		case "push":
			ref.Mode = "save"
		}
		out = append(out, ref)
	}
	return out
}

// gitlabReportTypes returns the sorted, deduplicated keys of a job's artifacts.reports map
// (`secret_detection`, `sast`, ...). artifacts is the raw `artifacts:` value of the merged
// configuration (the same value gitlabArtifacts reads); any shape other than a map with a
// `reports` map yields nil. yamlMap normalizes the yaml.v2 map[interface{}]interface{} shape
// (recursively, including the nested reports map) the same way gitlabArtifacts already relies
// on, so a direct type assertion to map[string]any would silently miss every real pipeline.
func gitlabReportTypes(artifacts any) []string {
	m := yamlMap(artifacts)
	if m == nil {
		return nil
	}
	reports, ok := m["reports"].(map[string]any)
	if !ok || len(reports) == 0 {
		return nil
	}
	out := make([]string, 0, len(reports))
	for k := range reports {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// gitlabArtifacts: the job's own artifacts: block is a produce entry named
// after the producing job (GitLab consumers refer to the job that produced
// an artifact, never to artifacts:name, which is only the archive's display
// name and is not kept here), and is always recorded first, regardless of
// what follows.
//
// Consume entries come from exactly one source. When dependencies: is
// present at all, GitLab restricts artifact downloads to exactly the jobs
// it lists, and needs: contributes nothing: the needs loop below is skipped
// entirely, even when needs: also names jobs or sets artifacts: true.
// "Present" means the raw value decodes to a non-nil []any, including the
// empty list ([]): dependencies: [] is GitLab's documented way to download
// no artifacts at all. An absent key is indistinguishable from nil via
// anyStrings, so the raw value is checked directly. When dependencies: is
// present, its string items become consume entries, deduplicated with seen.
//
// Only when dependencies: is absent does the needs: default apply: GitLab
// downloads the artifacts of every job a job needs, so a bare-string
// needs: entry (build) and a map entry ({job: build}) without an
// artifacts key are consume entries; artifacts: true is explicit opt-in
// (already the default) and artifacts: false opts out. A needs: entry
// carrying a project: or pipeline: key is a cross-project or
// parent-pipeline need, not a local job, and is skipped.
func gitlabArtifacts(jobName string, artifacts, needs, dependencies any) []ir.ArtifactRef {
	var out []ir.ArtifactRef
	if m := yamlMap(artifacts); m != nil {
		out = append(out, ir.ArtifactRef{Name: jobName, Paths: anyStrings(m["paths"]), Mode: "produce"})
	}
	if items, ok := dependencies.([]any); ok {
		seen := map[string]bool{}
		for _, dep := range anyStrings(items) {
			if !seen[dep] {
				seen[dep] = true
				out = append(out, ir.ArtifactRef{Name: dep, Mode: "consume"})
			}
		}
		return out
	}
	seen := map[string]bool{}
	if items, ok := needs.([]any); ok {
		for _, item := range items {
			var job string
			consume := true
			switch x := item.(type) {
			case string:
				job = x
			default:
				itemMap := yamlMap(item)
				if itemMap == nil {
					continue
				}
				if _, ok := itemMap["project"]; ok {
					continue
				}
				if _, ok := itemMap["pipeline"]; ok {
					continue
				}
				job, _ = itemMap["job"].(string)
				if withArtifacts, declared := itemMap["artifacts"].(bool); declared {
					consume = withArtifacts
				}
			}
			if job != "" && consume && !seen[job] {
				seen[job] = true
				out = append(out, ir.ArtifactRef{Name: job, Mode: "consume"})
			}
		}
	}
	return out
}

// gitlabEnvironmentName accepts environment: as a string or a map with name.
func gitlabEnvironmentName(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if m := yamlMap(v); m != nil {
		if name, ok := m["name"].(string); ok {
			return name
		}
	}
	return ""
}

func anyStrings(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
