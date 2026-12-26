package scanner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompareDetectsDependencyAndLicenseChanges(t *testing.T) {
	base := resultWithDependencies(
		diffDependency("removed", "1.0.0", "MIT", "allow"),
		diffDependency("version-change", "1.0.0", "MIT", "allow"),
		diffDependency("license-change", "1.0.0", "MIT", "allow"),
		diffDependency("unchanged", "1.0.0", "MIT", "allow"),
	)
	head := resultWithDependencies(
		diffDependency("added", "2.0.0", "Apache-2.0", "allow"),
		diffDependency("version-change", "1.1.0", "MIT", "allow"),
		diffDependency("license-change", "1.0.0", "GPL-3.0", "deny"),
		diffDependency("unchanged", "1.0.0", "MIT", "allow"),
	)

	result := Compare(base, head, "HEAD~1", "working tree")
	require.Equal(t, DiffSummary{Added: 1, Removed: 1, Changed: 2, NewViolations: 1}, result.Summary)
	require.Len(t, result.Changes, 4)
	for _, change := range result.Changes {
		switch change.Package {
		case "added":
			require.Equal(t, ChangeAdded, change.Type)
		case "removed":
			require.Equal(t, ChangeRemoved, change.Type)
		case "license-change":
			require.Equal(t, ChangeChanged, change.Type)
			require.True(t, change.NewViolation)
			require.Equal(t, "MIT", change.Before.License)
			require.Equal(t, "GPL-3.0", change.After.License)
		}
	}
}

func TestCompareDoesNotReportExistingViolationAsNew(t *testing.T) {
	base := resultWithDependencies(diffDependency("existing", "1.0.0", "GPL-3.0", "deny"))
	head := resultWithDependencies(diffDependency("existing", "1.0.0", "GPL-3.0", "deny"))
	result := Compare(base, head, "base", "head")
	require.Empty(t, result.Changes)
	require.Zero(t, result.Summary.NewViolations)
}

func resultWithDependencies(deps ...Dependency) *Result {
	result := NewResult("/project")
	for _, dep := range deps {
		result.Add(dep)
	}
	return result
}

func diffDependency(name, version, license, verdict string) Dependency {
	return Dependency{
		Name: name, Version: version, Ecosystem: "npm", Manifest: "package-lock.json",
		Licenses: []License{{SPDX: license}}, Verdict: verdict,
	}
}
