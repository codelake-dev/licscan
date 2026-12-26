package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/codelake-dev/licscan/internal/scanner"
)

const SchemaVersion = 1

type Entry struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	License   string `json:"license"`
	Manifest  string `json:"manifest,omitempty"`
	Reason    string `json:"reason"`
	Expires   string `json:"expires,omitempty"`
}

type Document struct {
	Version   int     `json:"version"`
	CreatedAt string  `json:"created_at"`
	Entries   []Entry `json:"entries"`
}

type Report struct {
	Applied int
	Expired int
	Stale   []Entry
}

func New(result *scanner.Result, reason string, now time.Time) *Document {
	doc := &Document{
		Version:   SchemaVersion,
		CreatedAt: now.UTC().Format(time.RFC3339),
		Entries:   []Entry{},
	}
	for _, dep := range result.Dependencies {
		if dep.Verdict != "deny" && dep.Verdict != "incompatible" {
			continue
		}
		doc.Entries = append(doc.Entries, Entry{
			Ecosystem: dep.Ecosystem,
			Package:   dep.Name,
			Version:   dep.Version,
			License:   dep.PrimaryLicense(),
			Manifest:  dep.Manifest,
			Reason:    reason,
		})
	}
	sort.Slice(doc.Entries, func(i, j int) bool {
		return entryKey(doc.Entries[i]) < entryKey(doc.Entries[j])
	})
	return doc
}

func Load(path string) (*Document, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	if doc.Version != SchemaVersion {
		return nil, fmt.Errorf("unsupported baseline version %d (expected %d)", doc.Version, SchemaVersion)
	}
	for i, entry := range doc.Entries {
		if entry.Ecosystem == "" || entry.Package == "" || entry.Version == "" || entry.License == "" {
			return nil, fmt.Errorf("baseline entry %d requires ecosystem, package, version and license", i+1)
		}
		if entry.Expires != "" {
			if _, err := time.Parse("2006-01-02", entry.Expires); err != nil {
				return nil, fmt.Errorf("baseline entry %d has invalid expires date: %w", i+1, err)
			}
		}
	}
	return &doc, nil
}

func Save(path string, doc *Document) error {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode baseline: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write baseline: %w", err)
	}
	return nil
}

func Apply(result *scanner.Result, doc *Document, now time.Time) Report {
	report := Report{Stale: []Entry{}}
	used := make([]bool, len(doc.Entries))
	today := now.UTC().Format("2006-01-02")
	for i := range result.Dependencies {
		dep := &result.Dependencies[i]
		for j, entry := range doc.Entries {
			if !matches(*dep, entry) {
				continue
			}
			used[j] = true
			if dep.Verdict != "deny" && dep.Verdict != "incompatible" {
				continue
			}
			if entry.Expires != "" && entry.Expires < today {
				report.Expired++
				continue
			}
			dep.OriginalVerdict = dep.Verdict
			dep.Verdict = "exempt"
			dep.BaselineReason = entry.Reason
			dep.BaselineExpires = entry.Expires
			dep.Reason = strings.TrimSpace("baseline: " + entry.Reason)
			report.Applied++
		}
	}
	for i, entry := range doc.Entries {
		if !used[i] {
			report.Stale = append(report.Stale, entry)
		}
	}
	return report
}

func matches(dep scanner.Dependency, entry Entry) bool {
	return dep.Ecosystem == entry.Ecosystem && dep.Name == entry.Package &&
		dep.Version == entry.Version && dep.PrimaryLicense() == entry.License && dep.Manifest == entry.Manifest
}

func entryKey(entry Entry) string {
	return strings.Join([]string{entry.Ecosystem, entry.Package, entry.Manifest, entry.Version, entry.License}, "\x00")
}
