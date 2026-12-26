package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/codelake-dev/licscan/internal/scanner"
	"github.com/codelake-dev/licscan/internal/scanner/format"
)

type diffOptions struct {
	base     string
	format   string
	ci       bool
	baseline string
}

func newDiffCommand() *cobra.Command {
	opts := &diffOptions{}
	cmd := &cobra.Command{
		Use:   "diff [base] [path]",
		Short: "Compare dependencies and licenses with a git revision",
		Long: `Compare the working tree with a git revision. Added, removed and changed
dependencies are reported together with version, license and policy changes.
Two-dot and three-dot git ranges are accepted; the comparison uses their base.`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				opts.base = args[0]
			}
			if len(args) > 1 {
				return runDiff(cmd, args[1], opts)
			}
			return runDiff(cmd, ".", opts)
		},
	}
	cmd.Flags().StringVar(&opts.base, "base", "HEAD~1", "git revision or range to compare against")
	cmd.Flags().StringVarP(&opts.format, "format", "f", formatTable, "output format (table, json, markdown)")
	cmd.Flags().BoolVar(&opts.ci, "ci", false, "CI mode — exit 1 only on new policy violations")
	cmd.Flags().StringVar(&opts.baseline, "baseline", "", "accept existing violations listed in this baseline file")
	return cmd
}

func runDiff(cmd *cobra.Command, path string, opts *diffOptions) error {
	if opts.format != formatTable && opts.format != formatJSON && opts.format != formatMarkdown {
		return fmt.Errorf("unsupported diff format %q (allowed: table, json, markdown)", opts.format)
	}
	baseRef := opts.base
	if baseRef == "" {
		baseRef = "HEAD~1"
	}
	snapshotPath, cleanup, err := snapshotGitRevision(path, baseRef)
	if err != nil {
		return err
	}
	defer cleanup()

	baseResult, _, err := scanProject(snapshotPath)
	if err != nil {
		return fmt.Errorf("scan base: %w", err)
	}
	headResult, _, err := scanProject(path)
	if err != nil {
		return fmt.Errorf("scan working tree: %w", err)
	}
	if opts.baseline != "" {
		if err := applyBaseline(cmd, headResult, opts.baseline); err != nil {
			return err
		}
	}
	result := scanner.Compare(baseResult, headResult, baseRef, "working tree")
	if err := renderDiff(cmd, result, opts.format); err != nil {
		return err
	}
	if opts.ci && result.Summary.NewViolations > 0 {
		printNewViolations(cmd, result)
		return fmt.Errorf("policy violation: %d new dependency/ies denied or incompatible", result.Summary.NewViolations)
	}
	return nil
}

func renderDiff(cmd *cobra.Command, result *scanner.DiffResult, formatName string) error {
	switch formatName {
	case formatTable:
		return format.DiffTable(cmd.OutOrStdout(), result)
	case formatJSON:
		return format.DiffJSON(cmd.OutOrStdout(), result)
	case formatMarkdown:
		return format.DiffMarkdown(cmd.OutOrStdout(), result)
	default:
		return fmt.Errorf("unsupported diff format %q", formatName)
	}
}

func printNewViolations(cmd *cobra.Command, result *scanner.DiffResult) {
	_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "\nNew policy violations:")
	for _, change := range result.Changes {
		if !change.NewViolation || change.After == nil {
			continue
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "  %s:%s@%s  %s — %s\n",
			change.Ecosystem, change.Package, change.After.Version, change.After.License, change.After.Reason)
	}
}
