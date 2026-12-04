package cmd

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	defaultconfig "github.com/getplumber/plumber/defaultConfig"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v2"
)

var (
	// config view flags
	configViewFile    string
	configViewNoColor bool
	configViewExplain bool

	// config generate flags
	configGenerateOutput  string
	configGenerateForce   bool
	configGenerateOverlay bool
	// config validate flags
	configValidateFile string
	// config diff flags
	configDiffFile    string
	configDiffNoColor bool
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage Plumber configuration",
	Long:  `Commands for viewing and managing Plumber configuration files.`,
}

var configViewCmd = &cobra.Command{
	Use:   "view",
	Short: "Display the effective configuration",
	Long: `Display a clean, human-readable view of the effective configuration.

This command loads and parses the configuration file, then displays it
without comments, making it easy to see exactly what settings are active.

Booleans are colorized for quick scanning:
  - true  → green
  - false → red

Examples:
  # View the default .plumber.yaml
  plumber config view

  # View a specific config file
  plumber config view --config custom-plumber.yaml

  # View without colors (for piping or scripts)
  plumber config view --no-color
`,
	RunE: runConfigView,
}

var configValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate a configuration file",
	SilenceUsage: true,
	Long: `Validate a Plumber configuration file for correctness.

This command checks the configuration file for:
  - Valid YAML syntax
  - Unknown configuration keys (warns with suggestions)
  - Required fields

Examples:
  # Validate the default .plumber.yaml
  plumber config validate

  # Validate a specific config file
  plumber config validate --config custom-plumber.yaml
`,
	RunE: runConfigValidate,
}

var configGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Write the default .plumber.yaml template (commented)",
	Long: `Write the official default .plumber.yaml to disk: the same file shipped
with Plumber, including comments and every control documented inline.

Use this when you want the full reference template (for example the first
commit in a repo, or CI that copies a known baseline).

Examples:
  plumber config generate
  plumber config generate --output my-plumber.yaml
  plumber config generate --force
`,
	RunE: runConfigGenerate,
}

var configInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Interactive wizard for a tailored minimal .plumber.yaml",
	Long: `Walk through policy choices in the terminal and write a minimal .plumber.yaml:
only the controls you enable, compact YAML, no long commented tutorial.

Use generate for the full default template with comments. Use init when you
want a smaller file shaped to your project.

Requires an interactive terminal (TTY). In CI or headless environments, use
generate and edit the file, or commit a hand-tuned config.

Related: https://github.com/getplumber/plumber/issues/125`,
	RunE: runConfigInit,
}

var configDiffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Display the difference between current config and defaults",
	Long: `Display a clean, human-readable view of the differences between the current config and defaults.

This command loads and parses the configuration file and the default config, and then compares them.

Differences are colorized for quick scanning:
  - Added/modified  → green
  - Removed → red

Examples:
  # compare the .plumber.yaml in root of repo with default config
  plumber config diff

  # compare the default config with a custom config
  plumber config diff --config custom-plumber.yaml

  # View diff without colors (for piping or scripts)
  plumber config diff --config custom-plumber.yaml --no-color`,
	RunE: runConfigDiff,
}

func init() {
	rootCmd.AddCommand(configCmd)
	configCmd.AddCommand(configViewCmd)
	configCmd.AddCommand(configGenerateCmd)
	configCmd.AddCommand(configInitCmd)
	configCmd.AddCommand(configValidateCmd)
	configCmd.AddCommand(configDiffCmd)
	configCmd.AddCommand(configMigrateCmd)
	configCmd.AddCommand(configResolveCmd)
	configCmd.AddCommand(configSlimCmd)

	configMigrateCmd.Flags().BoolVar(&configMigrateInPlace, "in-place", false, "Overwrite the input file in place (the original is backed up to <input>.bak)")
	configMigrateCmd.Flags().StringVar(&configMigrateInput, "input", "", "Input config path (default: .plumber.yaml)")
	configMigrateCmd.Flags().StringVar(&configMigrateOutput, "output", "", "Output path (default: <input>.v2 unless --in-place is set)")

	// config validate flags
	configValidateCmd.Flags().StringVarP(&configValidateFile, "config", "c", ".plumber.yaml", "Path to configuration file")
	configValidateCmd.Flags().BoolVar(&failWarnings, "fail-warnings", false, "Treat configuration warnings as errors (exit 2)")

	// config view flags
	configViewCmd.Flags().StringVarP(&configViewFile, "config", "c", ".plumber.yaml", "Path to configuration file")
	configViewCmd.Flags().BoolVar(&configViewNoColor, "no-color", false, "Disable colorized output")
	configViewCmd.Flags().BoolVar(&configViewExplain, "explain", false, "Also show whether each control comes from the base or your overlay")

	// config generate flags
	configGenerateCmd.Flags().StringVarP(&configGenerateOutput, "output", "o", ".plumber.yaml", "Output file path")
	configGenerateCmd.Flags().BoolVarP(&configGenerateForce, "force", "f", false, "Overwrite existing file")
	configGenerateCmd.Flags().BoolVar(&configGenerateOverlay, "overlay", false, "Write a minimal overlay starter (extends: plumber:default) instead of the full template")

	configInitCmd.Flags().StringVarP(&configInitOutput, "output", "o", ".plumber.yaml", "Path to write the generated configuration")
	configInitCmd.Flags().BoolVarP(&configInitForce, "force", "f", false, "Overwrite existing file without asking")

	// config diff flags
	configDiffCmd.Flags().StringVarP(&configDiffFile, "config", "c", ".plumber.yaml", "Path to configuration file")
	configDiffCmd.Flags().BoolVar(&configDiffNoColor, "no-color", false, "Disable colorized output")

	// config resolve flags
	configResolveCmd.Flags().StringVarP(&configResolveFile, "config", "c", ".plumber.yaml", "Path to configuration file")
	configResolveCmd.Flags().StringVarP(&configResolveOutput, "output", "o", "", "Write resolved config to this file (default: stdout)")

	// config slim flags
	configSlimCmd.Flags().StringVarP(&configSlimFile, "config", "c", ".plumber.yaml", "Path to the full configuration file")
	configSlimCmd.Flags().StringVarP(&configSlimOutput, "output", "o", "", "Write slim overlay to this file (default: stdout)")

}

// warnUndeclaredRunnerScope warns, once per provider, when an enabled
// jobsMustRunOnAuthorizedRunners names in appliesTo a capability the effective
// list does not declare: a run reports that control not evaluable
// (capability_undeclared), and config view says why before any run.
func warnUndeclaredRunnerScope(pc *configuration.PlumberConfig, effective []capability.Declaration) {
	declared := map[string]bool{}
	for _, d := range effective {
		declared[d.Name] = true
	}
	for _, provider := range []string{configuration.ProviderGitLab, configuration.ProviderGitHub} {
		c := pc.ControlsFor(provider).JobsMustRunOnAuthorizedRunners
		if !c.IsEnabled() {
			continue
		}
		for _, name := range c.ScopeCapabilities() {
			if !declared[name] {
				logrus.WithFields(logrus.Fields{"provider": provider, "capability": name}).
					Warn("jobsMustRunOnAuthorizedRunners: appliesTo names a capability the effective list does not declare, the control is not evaluable")
				break
			}
		}
	}
}

func runConfigView(cmd *cobra.Command, args []string) error {
	// Suppress debug logs for clean output (unless verbose)
	if !verbose {
		logrus.SetLevel(logrus.WarnLevel)
	}

	// Determine if we should colorize output
	useColor := !configViewNoColor
	// Auto-detect: disable color if not a terminal (unless explicitly set)
	if !cmd.Flags().Changed("no-color") {
		if fileInfo, _ := os.Stdout.Stat(); (fileInfo.Mode() & os.ModeCharDevice) == 0 {
			useColor = false
		}
	}

	config, _, _, err := configuration.LoadPlumberConfig(configViewFile)
	if err != nil {
		// Zero-config parity with `analyze`: when the user didn't point
		// --config at a specific file and none exists locally, show the
		// binary's embedded default (what a no-config scan would use)
		// rather than erroring. An explicit missing --config still errors.
		if !cmd.Flags().Changed("config") && errors.Is(err, configuration.ErrConfigNotFound) {
			config, _, _, err = configuration.LoadPlumberConfigFromBytes(defaultconfig.Get(), builtinDefaultConfigSource)
		}
		if err != nil {
			return err
		}
	}

	// The effective capabilities (spec 4.2): the file's own declarations, decoded the
	// strict way and checked against the bounds (capability.FromFile, the step the
	// provider shares, spec 4.6), filled in with the CLI's built-in list
	// (capability.Effective). This is exactly what a standalone run uses, so `config
	// view` always shows it, file key or not: without this a config carrying no
	// capabilities key printed nothing at all, even though the built-in
	// secret_detection capability was in force the whole time.
	effective := capability.Effective(capability.FromFile(config.Capabilities, logrus.WithField("context", "capability")))
	config.Capabilities = effective
	warnUndeclaredRunnerScope(config, effective)

	// Marshal to clean YAML (this strips comments)
	cleanYAML, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to serialize configuration: %w", err)
	}

	// Convert to string for processing
	output := string(cleanYAML)

	// Format nested arrays (like requiredGroups) for better readability
	output = formatNestedArrays(output)

	// Colorize if enabled
	if useColor {
		output = colorizeBooleans(output)
	}

	fmt.Print(output)

	if configViewExplain {
		data, _ := os.ReadFile(configViewFile)
		prov, err := controlProvenance(data)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "\nProvenance (base = inherited from plumber:default, overlay = set in your file):")
		for key, src := range prov {
			fmt.Fprintf(os.Stderr, "  %-70s %s\n", key, src)
		}
	}

	return nil
}

// colorizeBooleans replaces true/false with colorized versions
func colorizeBooleans(input string) string {
	// Match 'true' and 'false' as YAML boolean values (after : or as list items)
	// This regex ensures we only match actual boolean values, not substrings
	trueRegex := regexp.MustCompile(`(:\s*)true(\s*$)`)
	falseRegex := regexp.MustCompile(`(:\s*)false(\s*$)`)

	lines := strings.Split(input, "\n")
	for i, line := range lines {
		lines[i] = trueRegex.ReplaceAllString(line, fmt.Sprintf("${1}%strue%s${2}", colorGreen, colorReset))
		lines[i] = falseRegex.ReplaceAllString(lines[i], fmt.Sprintf("${1}%sfalse%s${2}", colorRed, colorReset))
	}

	return strings.Join(lines, "\n")
}

// formatNestedArrays converts block-style nested arrays to flow-style for better readability
// Changes:
//
//	requiredGroups:
//	- - item1
//	  - item2
//	- - item3
//
// To:
//
//	requiredGroups:
//	  - [item1, item2]
//	  - [item3]
func formatNestedArrays(input string) string {
	lines := strings.Split(input, "\n")
	var result []string
	i := 0

	for i < len(lines) {
		line := lines[i]

		// Check if this line is a key ending with "Groups:" (like requiredGroups:)
		if strings.HasSuffix(strings.TrimSpace(line), "Groups:") || strings.HasSuffix(strings.TrimSpace(line), "groups:") {
			result = append(result, line)
			i++

			// Get the base indentation for the array items
			baseIndent := ""
			if i < len(lines) {
				// Find indentation of first "- -" pattern
				trimmed := strings.TrimLeft(lines[i], " ")
				baseIndent = strings.Repeat(" ", len(lines[i])-len(trimmed))
			}

			// Process nested arrays
			for i < len(lines) {
				currentLine := lines[i]
				trimmedCurrent := strings.TrimSpace(currentLine)

				// Check if this is the start of a nested array (- - pattern or just -)
				if strings.HasPrefix(trimmedCurrent, "- -") || strings.HasPrefix(trimmedCurrent, "- ") {
					// Collect all items in this group
					var groupItems []string

					// Get current line's indentation
					lineIndent := len(currentLine) - len(strings.TrimLeft(currentLine, " "))

					// Check if it's a "- -" pattern (nested array start)
					if strings.HasPrefix(trimmedCurrent, "- -") {
						// First item is after "- -"
						firstItem := strings.TrimPrefix(trimmedCurrent, "- -")
						firstItem = strings.TrimSpace(firstItem)
						if firstItem != "" {
							groupItems = append(groupItems, firstItem)
						}
						i++

						// Continue collecting items that are indented (continuation of same group)
						for i < len(lines) {
							nextLine := lines[i]
							nextTrimmed := strings.TrimSpace(nextLine)
							nextIndent := len(nextLine) - len(strings.TrimLeft(nextLine, " "))

							// If it's a "- " at greater indent, it's part of this group
							if strings.HasPrefix(nextTrimmed, "- ") && nextIndent > lineIndent {
								item := strings.TrimPrefix(nextTrimmed, "- ")
								item = strings.TrimSpace(item)
								if item != "" {
									groupItems = append(groupItems, item)
								}
								i++
							} else {
								break
							}
						}

						// Format as flow-style array
						if len(groupItems) > 0 {
							flowArray := "[" + strings.Join(groupItems, ", ") + "]"
							result = append(result, baseIndent+"  - "+flowArray)
						}
					} else if strings.HasPrefix(trimmedCurrent, "- ") && !strings.HasPrefix(trimmedCurrent, "- -") {
						// Single item array or regular list item - check if we're still in requiredGroups context
						// This might be a different key, so break out
						break
					}
				} else if trimmedCurrent == "" {
					// Empty line, keep it
					result = append(result, currentLine)
					i++
				} else if !strings.HasPrefix(trimmedCurrent, "-") && strings.Contains(trimmedCurrent, ":") {
					// This is a new key, break out of the nested array processing
					break
				} else {
					// Something else, move on
					i++
				}
			}
		} else {
			result = append(result, line)
			i++
		}
	}

	return strings.Join(result, "\n")
}

// minimalOverlayStarter returns a tiny overlay config that inherits
// everything from Plumber's baseline and shows how to override one control.
func minimalOverlayStarter() string {
	return `# Plumber overlay config. Inherits every control from Plumber's
# baseline; you only write what you change. New controls Plumber ships
# appear automatically. Run 'plumber config resolve' to see the full
# effective config, or 'plumber config generate' for the commented template.
extends: plumber:default
version: "2.0"

# Example overrides (delete or edit):
# github:
#   controls:
#     githubActionMustComeFromAuthorizedSources:
#       includePlumberDefaults: true   # keep the curated trusted orgs
#       trustedGithubActions:
#         - myorg
`
}

func runConfigGenerate(cmd *cobra.Command, args []string) error {
	if !verbose {
		logrus.SetLevel(logrus.WarnLevel)
	}

	// Check if file already exists
	if _, err := os.Stat(configGenerateOutput); err == nil {
		if !configGenerateForce {
			return fmt.Errorf("file %s already exists. Use --force to overwrite", configGenerateOutput)
		}
		fmt.Fprintf(os.Stderr, "Overwriting existing file: %s\n", configGenerateOutput)
	}

	// Get embedded default config
	configContent := defaultconfig.Get()
	if configGenerateOverlay {
		configContent = []byte(minimalOverlayStarter())
	}

	// Write to file
	if err := os.WriteFile(configGenerateOutput, configContent, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	fmt.Printf("Generated %s\n", configGenerateOutput)
	fmt.Println("\nNext steps:")
	fmt.Println("  1. Review and customize the configuration for your needs")
	if detected := autoDetectProviderForInit(); len(detected) == 1 && detected[0] == provGitHub {
		fmt.Println("  2. Authenticate: run `gh auth login`, or export GH_TOKEN=<token>")
		fmt.Println("  3. Run: plumber analyze  (auto-detects your repo, or: plumber analyze --github-url github.com --project <owner>/<repo>)")
	} else {
		fmt.Println("  2. Export the GITLAB_TOKEN environment variable if you haven't already")
		fmt.Println("  3. Run: plumber analyze  (auto-detects your repo, or: plumber analyze --gitlab-url <url> --project <group>/<project>)")
	}

	return nil
}

func runConfigValidate(cmd *cobra.Command, args []string) error {
	if !verbose {
		logrus.SetLevel(logrus.WarnLevel)
	}

	_, _, warnings, err := configuration.LoadPlumberConfig(configValidateFile)
	if err != nil {
		return fmt.Errorf("failed to validate configuration: %w", err)
	}

	if len(warnings) > 0 {
		fmt.Fprintf(os.Stderr, "Configuration validation warnings:\n")
		for _, warning := range warnings {
			fmt.Fprintf(os.Stderr, "  - %s\n", warning)
		}
		fmt.Fprintf(os.Stderr, "\nConfiguration loaded from: %s\n", configValidateFile)
		if failWarnings {
			return fmt.Errorf("configuration has %d warning(s) and --fail-warnings is set", len(warnings))
		}
	} else {
		fmt.Printf("Configuration %s is valid.\n", configValidateFile)
	}

	return nil
}

func runConfigDiff(cmd *cobra.Command, args []string) error {
	useColor := !configDiffNoColor
	if !cmd.Flags().Changed("no-color") {
		if fileInfo, _ := os.Stdout.Stat(); (fileInfo.Mode() & os.ModeCharDevice) == 0 {
			useColor = false
		}
	}

	// Read raw bytes instead of LoadPlumberConfig so that unknown/extra
	// keys in the user file are preserved for comparison.
	userBytes, err := os.ReadFile(configDiffFile)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("config file not found: %s", configDiffFile)
		}
		return err
	}

	defaultBytes := defaultconfig.Get()

	defaultMap, err := flattenYamlContentsIntoMap(defaultBytes)
	if err != nil {
		return fmt.Errorf("failed to convert default config into map: %w", err)
	}

	userMap, err := flattenYamlContentsIntoMap(userBytes)
	if err != nil {
		return fmt.Errorf("failed to convert user config into map: %w", err)
	}

	printDiffReport(defaultMap, userMap, useColor)
	return nil
}

// printDiffReport compares two flattened config maps and prints the
// three diff sections: changed, missing from user, unknown in user.
func printDiffReport(defaultMap, userMap map[string]any, useColor bool) {
	defaultKeys := make([]string, 0, len(defaultMap))
	for k := range defaultMap {
		defaultKeys = append(defaultKeys, k)
	}

	var changed []string
	var missingFromUser []string
	matchingUserKeys := make(map[string]struct{})

	for key, defaultVal := range defaultMap {
		if userVal, exists := userMap[key]; exists {
			if !reflect.DeepEqual(defaultVal, userVal) {
				changed = append(changed, key)
			}
			matchingUserKeys[key] = struct{}{}
		} else {
			missingFromUser = append(missingFromUser, key)
		}
	}

	// Keys that exist in the schema but are commented out in the default
	// file (e.g. "required" for pipelineMustIncludeComponent) should not
	// be flagged as unknown. Treat them as changed from the implicit zero
	// value (nil).
	schemaKeys := configuration.ValidFlatKeys()

	var unknownInUser []string
	for key := range userMap {
		if _, ok := matchingUserKeys[key]; ok {
			continue
		}
		if _, ok := schemaKeys[key]; ok {
			defaultMap[key] = nil
			changed = append(changed, key)
			continue
		}
		unknownInUser = append(unknownInUser, key)
	}

	sort.Strings(changed)
	sort.Strings(missingFromUser)
	sort.Strings(unknownInUser)

	// --- Controls changed from defaults ---
	fmt.Println("\nControls changed from defaults:")
	if len(changed) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, key := range changed {
			printChange(key, defaultMap[key], userMap[key], useColor)
		}
	}

	// --- New keys in default (missing from your config) ---
	fmt.Println("\nNew keys in default (missing from your config):")
	if len(missingFromUser) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, key := range missingFromUser {
			defaultVal := defaultMap[key]
			if useColor {
				fmt.Printf("  %s%s%s (default: %v)\n", colorYellow, key, colorReset, defaultVal)
			} else {
				fmt.Printf("  %s (default: %v)\n", key, defaultVal)
			}
		}
	}

	// --- Unknown keys in your config (not in defaults) ---
	fmt.Println("\nUnknown keys in your config (not in defaults):")
	if len(unknownInUser) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, key := range unknownInUser {
			suggestion := configuration.FindClosestMatch(key, defaultKeys)
			if useColor {
				if suggestion != "" {
					fmt.Printf("  %s%s%s ← possible typo? Did you mean %q?\n", colorRed, key, colorReset, suggestion)
				} else {
					fmt.Printf("  %s%s%s\n", colorRed, key, colorReset)
				}
			} else {
				if suggestion != "" {
					fmt.Printf("  %s ← possible typo? Did you mean %q?\n", key, suggestion)
				} else {
					fmt.Printf("  %s\n", key)
				}
			}
		}
	}
}

// Converts YAML contents into a map and then flattens that map
func flattenYamlContentsIntoMap(contents []byte) (map[string]any, error) {

	var convertedMap map[string]any
	if err := yaml.Unmarshal(contents, &convertedMap); err != nil {
		return nil, err
	}
	return flattenMap(convertedMap), nil
}

func flattenMap(mapToFlatten map[string]any) map[string]any {
	result := make(map[string]any)
	flattenRecursive("", mapToFlatten, result)
	return result
}

// Recursively flattens the map and returns a flattened map
// Keys are concatenated with . to indicate various levels of
// indentation.
func flattenRecursive(prefix string, currentMap map[string]any, result map[string]any) {
	for key, value := range currentMap {
		newKey := key
		if prefix != "" {
			newKey = prefix + "." + key
		}
		if childMap, ok := value.(map[string]any); ok {
			flattenRecursive(newKey, childMap, result)
		} else if interfaceMap, ok := value.(map[interface{}]interface{}); ok {
			converted := make(map[string]any)
			for k, v := range interfaceMap {
				converted[fmt.Sprintf("%v", k)] = v
			}
			flattenRecursive(newKey, converted, result)
		} else {
			result[newKey] = value
		}
	}
}

// printChange prints a single changed key with appropriate formatting.
// Slices get a multi-line add/remove diff; scalars get a one-line "old → new".
func printChange(key string, defaultVal, userVal any, useColor bool) {
	isDefaultSlice := defaultVal != nil && reflect.TypeOf(defaultVal).Kind() == reflect.Slice
	isUserSlice := userVal != nil && reflect.TypeOf(userVal).Kind() == reflect.Slice

	if isDefaultSlice && isUserSlice {
		printSliceDiff(key, defaultVal, userVal, useColor)
		return
	}

	oldDisplay := formatDiffValue(defaultVal)
	newDisplay := formatDiffValue(userVal)

	if useColor {
		fmt.Printf("  %s: %s%s%s → %s%s%s\n", key,
			colorRed, oldDisplay, colorReset,
			colorGreen, newDisplay, colorReset)
	} else {
		fmt.Printf("  %s: %s → %s\n", key, oldDisplay, newDisplay)
	}
}

func formatDiffValue(v any) string {
	if v == nil {
		return "(unset)"
	}
	return fmt.Sprintf("%v", v)
}

// printSliceDiff shows added/removed items in a compact, multi-line format:
//
//	key:
//	  - removed_item
//	  + added_item
func printSliceDiff(key string, defaultVal, userVal any, useColor bool) {
	slice1 := toStringSlice(defaultVal)
	slice2 := toStringSlice(userVal)

	set1 := make(map[string]struct{}, len(slice1))
	set2 := make(map[string]struct{}, len(slice2))
	for _, s := range slice1 {
		set1[s] = struct{}{}
	}
	for _, s := range slice2 {
		set2[s] = struct{}{}
	}

	var removed, added []string
	for _, s := range slice1 {
		if _, ok := set2[s]; !ok {
			removed = append(removed, s)
		}
	}
	for _, s := range slice2 {
		if _, ok := set1[s]; !ok {
			added = append(added, s)
		}
	}

	sort.Strings(removed)
	sort.Strings(added)

	fmt.Printf("  %s:\n", key)
	for _, s := range removed {
		if useColor {
			fmt.Printf("    %s- %s%s\n", colorRed, s, colorReset)
		} else {
			fmt.Printf("    - %s\n", s)
		}
	}
	for _, s := range added {
		if useColor {
			fmt.Printf("    %s+ %s%s\n", colorGreen, s, colorReset)
		} else {
			fmt.Printf("    + %s\n", s)
		}
	}
}

func toStringSlice(v any) []string {
	rv := reflect.ValueOf(v)
	out := make([]string, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		out[i] = fmt.Sprintf("%v", rv.Index(i).Interface())
	}
	return out
}
