package cli

import (
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/xiaosq2000/sing-box-manager/internal/diagnostic"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
)

func diagnosticCommands(root *cobra.Command, env Env, exit *int) {
	command := func(use, help string, args cobra.PositionalArgs, run func(*cobra.Command, []string)) *cobra.Command {
		cmd := &cobra.Command{Use: use, Short: help, Args: args, Run: run, ValidArgsFunction: fixedChoices()}
		cmd.Flags().BoolP("help", "h", false, i18n.T("Show help for this command"))
		return cmd
	}
	var ipOptions diagnosticOptions
	ip := command("ip", i18n.T("Observe exit IPs through the active sbc route"), argumentRange(0, 0), func(_ *cobra.Command, _ []string) { *exit = runDiagnostic(env, "ip", nil, ipOptions) })
	ip.GroupID = "proxy"
	ip.Flags().BoolVar(&ipOptions.dualStack, "dual-stack", false, i18n.T("Request IPv6 observations as well, subject to the active policy"))
	ip.Flags().BoolVar(&ipOptions.json, "json", false, i18n.T("Print a versioned JSON result"))
	root.AddCommand(ip)

	var checkOptions diagnosticOptions
	var checkAll bool
	checkOptions.samples = 1
	check := command("check [URL...]", i18n.T("Check website responses through the active sbc route"), nil, func(_ *cobra.Command, args []string) {
		var targets []diagnostic.Target
		if len(args) != 0 {
			for _, arg := range args {
				target, _ := diagnostic.ParseTarget(arg)
				targets = append(targets, target)
			}
		} else {
			preset := checkOptions.preset
			if checkAll {
				preset = "all"
			} else if preset == "" {
				preset = "default"
			}
			var err error
			targets, err = diagnostic.Preset(preset)
			if err != nil {
				*exit = fail(env, i18n.New("unknown diagnostic preset"))
				return
			}
		}
		*exit = runDiagnostic(env, "check", targets, checkOptions)
	})
	check.GroupID = "proxy"
	check.Flags().IntVar(&checkOptions.samples, "samples", 1, i18n.T("Samples per website, from 1 to 5"))
	check.Flags().StringVar(&checkOptions.preset, "preset", "", i18n.T("Built-in website set: default, china, global, or ai"))
	check.Flags().BoolVar(&checkAll, "all", false, i18n.T("Check all built-in website presets, including AI sites"))
	check.Flags().BoolVar(&checkOptions.json, "json", false, i18n.T("Print a versioned JSON result"))
	check.RegisterFlagCompletionFunc("preset", fixedChoices("default", "china", "global", "ai"))
	check.Args = func(_ *cobra.Command, args []string) error {
		if checkOptions.samples < 1 || checkOptions.samples > 5 || len(args) > diagnostic.MaxTargets ||
			(len(args) > 0 && (checkOptions.preset != "" || checkAll)) ||
			(checkOptions.preset != "" && checkAll) {
			return i18n.New("check takes HTTPS URLs, --preset, or --all, with --samples from 1 to 5")
		}
		if checkOptions.preset != "" {
			if _, err := diagnostic.Preset(checkOptions.preset); err != nil {
				return i18n.New("unknown diagnostic preset")
			}
		}
		for _, arg := range args {
			if _, err := diagnostic.ParseTarget(arg); err != nil {
				return i18n.New("check requires valid public HTTPS URLs without embedded credentials")
			}
		}
		return nil
	}
	root.AddCommand(check)

	speed := command("speed", i18n.T("Download throughput tests require the explicit download subcommand"), argumentRange(0, 0), func(cmd *cobra.Command, _ []string) { cmd.Help() })
	speed.GroupID = "proxy"
	var downloadOptions diagnosticOptions
	var size string
	download := command("download", i18n.T("Measure bounded single-stream download throughput through the active route"), nil, func(_ *cobra.Command, _ []string) { *exit = runDiagnostic(env, "speed.download", nil, downloadOptions) })
	download.Flags().StringVar(&size, "size", "20MB", i18n.T("Payload budget, from 1 to 99 decimal MB"))
	download.Flags().BoolVar(&downloadOptions.json, "json", false, i18n.T("Print a versioned JSON result"))
	download.Args = func(cmd *cobra.Command, args []string) error {
		if err := argumentRange(0, 0)(cmd, args); err != nil {
			return err
		}
		value := strings.TrimSuffix(strings.ToUpper(size), "MB")
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 99 {
			return i18n.New("download size must be a whole number from 1 to 99 MB")
		}
		downloadOptions.megabytes = n
		return nil
	}
	speed.AddCommand(download)
	root.AddCommand(speed)
}
