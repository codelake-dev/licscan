package format

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/codelake-dev/licscan/internal/scanner"
)

func DiffJSON(w io.Writer, result *scanner.DiffResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(result)
}

func DiffTable(w io.Writer, result *scanner.DiffResult) error {
	if _, err := fmt.Fprintf(w, "LicScan diff: %s → %s\n\n", result.Base, result.Head); err != nil {
		return err
	}
	if len(result.Changes) == 0 {
		_, err := fmt.Fprintln(w, "No dependency or license changes.")
		return err
	}
	for _, change := range result.Changes {
		if _, err := fmt.Fprintln(w, formatDiffLine(change)); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "\nSummary: %d added · %d removed · %d changed · %d new violations\n",
		result.Summary.Added, result.Summary.Removed, result.Summary.Changed, result.Summary.NewViolations)
	return err
}

func DiffMarkdown(w io.Writer, result *scanner.DiffResult) error {
	var b strings.Builder
	fmt.Fprintln(&b, "## LicScan dependency diff")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "**Comparison:** `%s` → `%s`  \n", result.Base, result.Head)
	fmt.Fprintf(&b, "**Changes:** %d added · %d removed · %d changed  \n",
		result.Summary.Added, result.Summary.Removed, result.Summary.Changed)
	fmt.Fprintf(&b, "**New policy violations:** %d\n\n", result.Summary.NewViolations)
	if len(result.Changes) == 0 {
		fmt.Fprintln(&b, "_No dependency or license changes._")
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintln(&b, "| Change | Package | Version | License | Verdict |")
	fmt.Fprintln(&b, "|---|---|---|---|---|")
	for _, change := range result.Changes {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n",
			changeMarker(change.Type), escapeMarkdownCell(change.Package),
			diffVersion(change), diffLicense(change), diffVerdict(change))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func formatDiffLine(change scanner.Change) string {
	violation := ""
	if change.NewViolation {
		violation = "  NEW VIOLATION"
	}
	return fmt.Sprintf("%s %s:%s  %s  %s  %s%s",
		changeMarker(change.Type), change.Ecosystem, change.Package,
		diffVersion(change), diffLicense(change), diffVerdict(change), violation)
}

func changeMarker(changeType string) string {
	switch changeType {
	case scanner.ChangeAdded:
		return "+"
	case scanner.ChangeRemoved:
		return "-"
	default:
		return "~"
	}
}

func diffVersion(change scanner.Change) string {
	before, after := "", ""
	if change.Before != nil {
		before = change.Before.Version
	}
	if change.After != nil {
		after = change.After.Version
	}
	return diffValues(before, after, change.Type)
}

func diffLicense(change scanner.Change) string {
	before, after := "", ""
	if change.Before != nil {
		before = change.Before.License
	}
	if change.After != nil {
		after = change.After.License
	}
	return diffValues(before, after, change.Type)
}

func diffVerdict(change scanner.Change) string {
	before, after := "", ""
	if change.Before != nil {
		before = change.Before.Verdict
	}
	if change.After != nil {
		after = change.After.Verdict
	}
	return diffValues(before, after, change.Type)
}

func diffValues(before, after, changeType string) string {
	if changeType == scanner.ChangeAdded {
		return fmt.Sprintf("`%s`", after)
	}
	if changeType == scanner.ChangeRemoved {
		return fmt.Sprintf("`%s`", before)
	}
	if before == after {
		return fmt.Sprintf("`%s`", after)
	}
	return fmt.Sprintf("`%s` → `%s`", before, after)
}
