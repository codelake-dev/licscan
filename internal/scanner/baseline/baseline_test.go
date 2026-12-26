package baseline

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/codelake-dev/licscan/internal/scanner"
)

func TestNewRecordsOnlyCurrentViolations(t *testing.T) {
	result := resultWith(
		baselineDependency("denied", "1.0.0", "GPL-3.0", "deny"),
		baselineDependency("allowed", "1.0.0", "MIT", "allow"),
	)
	doc := New(result, "accepted legacy finding", time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	require.Len(t, doc.Entries, 1)
	require.Equal(t, "denied", doc.Entries[0].Package)
	require.Equal(t, "accepted legacy finding", doc.Entries[0].Reason)
}

func TestApplySuppressesExactFindingAndReportsStaleEntries(t *testing.T) {
	result := resultWith(baselineDependency("denied", "1.0.0", "GPL-3.0", "deny"))
	doc := &Document{Version: SchemaVersion, Entries: []Entry{
		{Ecosystem: "npm", Package: "denied", Version: "1.0.0", License: "GPL-3.0", Manifest: "package-lock.json", Reason: "legacy"},
		{Ecosystem: "npm", Package: "gone", Version: "1.0.0", License: "GPL-3.0", Manifest: "package-lock.json"},
	}}
	report := Apply(result, doc, time.Now())
	require.Equal(t, 1, report.Applied)
	require.Len(t, report.Stale, 1)
	dep := result.Dependencies[0]
	require.Equal(t, "exempt", dep.Verdict)
	require.Equal(t, "deny", dep.OriginalVerdict)
	require.Equal(t, "legacy", dep.BaselineReason)
}

func TestApplyRejectsExpiredAndChangedFindings(t *testing.T) {
	result := resultWith(
		baselineDependency("expired", "1.0.0", "GPL-3.0", "deny"),
		baselineDependency("changed", "2.0.0", "GPL-3.0", "deny"),
	)
	doc := &Document{Version: SchemaVersion, Entries: []Entry{
		{Ecosystem: "npm", Package: "expired", Version: "1.0.0", License: "GPL-3.0", Manifest: "package-lock.json", Expires: "2026-01-01"},
		{Ecosystem: "npm", Package: "changed", Version: "1.0.0", License: "GPL-3.0", Manifest: "package-lock.json"},
	}}
	report := Apply(result, doc, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	require.Zero(t, report.Applied)
	require.Equal(t, 1, report.Expired)
	require.Equal(t, "deny", result.Dependencies[0].Verdict)
	require.Equal(t, "deny", result.Dependencies[1].Verdict)
	require.Len(t, report.Stale, 1)
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	doc := &Document{Version: SchemaVersion, CreatedAt: "2026-12-24T00:00:00Z", Entries: []Entry{
		{Ecosystem: "npm", Package: "demo", Version: "1.0.0", License: "GPL-3.0", Reason: "legacy"},
	}}
	require.NoError(t, Save(path, doc))
	loaded, err := Load(path)
	require.NoError(t, err)
	require.Equal(t, doc, loaded)
}

func TestLoadRejectsInvalidExpiration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	doc := &Document{Version: SchemaVersion, Entries: []Entry{
		{Ecosystem: "npm", Package: "demo", Version: "1.0.0", License: "GPL-3.0", Expires: "tomorrow"},
	}}
	require.NoError(t, Save(path, doc))
	_, err := Load(path)
	require.ErrorContains(t, err, "invalid expires date")
}

func resultWith(deps ...scanner.Dependency) *scanner.Result {
	result := scanner.NewResult("/project")
	for _, dep := range deps {
		result.Add(dep)
	}
	return result
}

func baselineDependency(name, version, license, verdict string) scanner.Dependency {
	return scanner.Dependency{
		Name: name, Version: version, Ecosystem: "npm", Manifest: "package-lock.json",
		Licenses: []scanner.License{{SPDX: license}}, Verdict: verdict,
	}
}
