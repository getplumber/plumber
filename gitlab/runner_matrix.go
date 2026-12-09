package gitlab

import (
	"fmt"
	"maps"
	"regexp"
	"sort"

	"github.com/getplumber/plumber/internal/ir"
)

// maxRunnerMatrixJobs is the most jobs GitLab runs for one parallel:matrix; a larger matrix
// is refused by GitLab and is not read here.
const maxRunnerMatrixJobs = 200

// maxRunnerCombinations bounds the distinct runners listed for one job (the same bound as
// the GitHub collector's): past it the tags stand alone, decided at run time.
const maxRunnerCombinations = 64

// tagVariable is one `$VAR`, `${VAR}` or `%VAR%` reference in a runner tag, the three
// forms GitLab expands.
var tagVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)

// runnerMatrix expands a job's runner tags once per job of its `parallel:matrix` when they
// read a matrix variable (`tags: [$RUNNER]`): each variable the combination defines is
// written in, any other variable is kept (and stays an expression). Each combination carries
// only the variables its tags read, so jobs asking for the same runner are listed once,
// sorted by their tags. Nil when the tags read no matrix variable, the job has no matrix,
// the matrix runs more jobs than GitLab allows, or more than maxRunnerCombinations distinct
// runners would be listed.
func runnerMatrix(tags []string, parallel any) []ir.RunnerCombination {
	combos := parallelMatrix(parallel)
	if len(combos) == 0 {
		return nil
	}
	reads := false
	for _, t := range tags {
		for _, m := range tagVariable.FindAllStringSubmatch(t, -1) {
			for _, c := range combos {
				if _, ok := c[m[1]+m[2]+m[3]]; ok {
					reads = true
				}
			}
		}
	}
	if !reads {
		return nil
	}
	seen := map[string]bool{}
	var out []ir.RunnerCombination
	for _, combo := range combos {
		used := map[string]string{}
		rc := ir.RunnerCombination{}
		for _, t := range tags {
			s := tagVariable.ReplaceAllStringFunc(t, func(ref string) string {
				m := tagVariable.FindStringSubmatch(ref)
				name := m[1] + m[2] + m[3]
				v, ok := combo[name]
				if !ok {
					return ref
				}
				used[name] = v
				return v
			})
			rc.Labels = append(rc.Labels, ir.RunnerLabel{Label: s, Expression: tagVariable.MatchString(s)})
		}
		rc.Matrix = used
		key := fmt.Sprint(rc.Labels)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, rc)
	}
	if len(out) > maxRunnerCombinations {
		return nil
	}
	sort.SliceStable(out, func(a, b int) bool { return fmt.Sprint(out[a].Labels) < fmt.Sprint(out[b].Labels) })
	return out
}

// parallelMatrix reads `parallel: {matrix: [...]}` into the jobs GitLab runs: each entry's
// variables crossed (a variable holds one value or a list of them), the entries' jobs
// concatenated. A value that is not a scalar is skipped. Nil when there is no matrix or it
// runs more than maxRunnerMatrixJobs jobs.
func parallelMatrix(parallel any) []map[string]string {
	entries, _ := yamlMap(parallel)["matrix"].([]any)
	var out []map[string]string
	for _, e := range entries {
		vars := yamlMap(e)
		names := make([]string, 0, len(vars))
		for k := range vars {
			names = append(names, k)
		}
		sort.Strings(names)
		jobs := []map[string]string{{}}
		for _, name := range names {
			values := scalarStrings(vars[name])
			if len(values) == 0 {
				continue
			}
			// Bounded before anything is built: both factors stay within
			// maxRunnerMatrixJobs, so the product cannot overflow, and a matrix
			// GitLab would refuse is never expanded.
			if len(values) > maxRunnerMatrixJobs || len(out)+len(jobs)*len(values) > maxRunnerMatrixJobs {
				return nil
			}
			var next []map[string]string
			for _, j := range jobs {
				for _, v := range values {
					c := maps.Clone(j)
					c[name] = v
					next = append(next, c)
				}
			}
			jobs = next
		}
		out = append(out, jobs...)
	}
	return out
}

// scalarStrings reads one matrix variable: a scalar or a list of scalars, each as text.
func scalarStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, item := range x {
			out = append(out, scalarStrings(item)...)
		}
		return out
	case string:
		return []string{x}
	case int, int64, float64, bool:
		return []string{fmt.Sprint(x)}
	}
	return nil
}
