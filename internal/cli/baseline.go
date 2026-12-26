package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/codelake-dev/licscan/internal/scanner/baseline"
)

const DefaultBaselineFile = ".licscan-baseline.json"

type baselineCreateOptions struct {
	output  string
	reason  string
	expires string
	force   bool
}

func newBaselineCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "Manage accepted findings for existing projects",
	}
	cmd.AddCommand(newBaselineCreateCommand())
	return cmd
}

func newBaselineCreateCommand() *cobra.Command {
	opts := &baselineCreateOptions{}
	cmd := &cobra.Command{
		Use:   "create [path]",
		Short: "Create a baseline from current policy violations",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			return runBaselineCreate(cmd, path, opts)
		},
	}
	cmd.Flags().StringVarP(&opts.output, "output", "o", "", "baseline file path (default: <path>/"+DefaultBaselineFile+")")
	cmd.Flags().StringVar(&opts.reason, "reason", "Existing finding accepted during baseline creation", "reason stored on every entry")
	cmd.Flags().StringVar(&opts.expires, "expires", "", "expiration date for every entry (YYYY-MM-DD)")
	cmd.Flags().BoolVar(&opts.force, "force", false, "overwrite an existing baseline file")
	return cmd
}

func runBaselineCreate(cmd *cobra.Command, path string, opts *baselineCreateOptions) error {
	if opts.expires != "" {
		if _, err := time.Parse("2006-01-02", opts.expires); err != nil {
			return fmt.Errorf("invalid --expires date: %w", err)
		}
	}
	result, _, err := scanProject(path)
	if err != nil {
		return err
	}
	output := opts.output
	if output == "" {
		output = filepath.Join(result.ScanPath, DefaultBaselineFile)
	}
	if !opts.force {
		if _, err := os.Stat(output); err == nil {
			return fmt.Errorf("baseline %s already exists (use --force to overwrite)", output)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("check baseline %s: %w", output, err)
		}
	}
	doc := baseline.New(result, opts.reason, time.Now())
	for i := range doc.Entries {
		doc.Entries[i].Expires = opts.expires
	}
	if err := baseline.Save(output, doc); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Baseline created: %s\n%d existing violation(s) recorded\n", output, len(doc.Entries))
	return nil
}
