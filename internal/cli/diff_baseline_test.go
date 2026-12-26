package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/codelake-dev/licscan/internal/scanner"
)

func TestDiffDetectsNewViolationFromGitRevision(t *testing.T) {
	dir := t.TempDir()
	initGitRepository(t, dir)
	writeNpmLicense(t, dir, "MIT")
	gitCommitAll(t, dir, "initial")
	writeNpmLicense(t, dir, "GPL-3.0")

	stdout, stderr, err := runCmd(t, "diff", "HEAD...HEAD", dir, "--ci", "--format", "json")
	require.ErrorContains(t, err, "1 new dependency")
	require.Contains(t, stderr.String(), "New policy violations")
	var result scanner.DiffResult
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &result))
	require.Equal(t, 1, result.Summary.Changed)
	require.Equal(t, 1, result.Summary.NewViolations)
	require.Equal(t, "MIT", result.Changes[0].Before.License)
	require.Equal(t, "GPL-3.0", result.Changes[0].After.License)
}

func TestDiffCIDoesNotFailOnExistingViolation(t *testing.T) {
	dir := t.TempDir()
	initGitRepository(t, dir)
	writeNpmLicense(t, dir, "GPL-3.0")
	gitCommitAll(t, dir, "initial")

	stdout, _, err := runCmd(t, "diff", "HEAD", dir, "--ci")
	require.NoError(t, err)
	require.Contains(t, stdout.String(), "No dependency or license changes")
}

func TestDiffMarkdownIsCompact(t *testing.T) {
	dir := t.TempDir()
	initGitRepository(t, dir)
	writeNpmLicense(t, dir, "MIT")
	gitCommitAll(t, dir, "initial")
	writeNpmLicense(t, dir, "Apache-2.0")

	stdout, _, err := runCmd(t, "diff", "HEAD", dir, "--format", "markdown")
	require.NoError(t, err)
	require.Contains(t, stdout.String(), "| Change | Package |")
	require.Contains(t, stdout.String(), "`MIT` → `Apache-2.0`")
}

func TestBaselineCreateSuppressesOnlyMatchingViolation(t *testing.T) {
	dir := t.TempDir()
	writeNpmLicense(t, dir, "GPL-3.0")
	baselinePath := filepath.Join(dir, "accepted.json")

	_, _, err := runCmd(t, "baseline", "create", dir, "--output", baselinePath, "--reason", "legacy dependency")
	require.NoError(t, err)
	stdout, stderr, err := runCmd(t, "scan", dir, "--ci", "--baseline", baselinePath, "--format", "json")
	require.NoError(t, err)
	require.Contains(t, stderr.String(), "1 existing violation(s) suppressed")
	var result scanner.Result
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &result))
	require.Equal(t, "exempt", result.Dependencies[0].Verdict)
	require.Equal(t, "deny", result.Dependencies[0].OriginalVerdict)
	require.Equal(t, "legacy dependency", result.Dependencies[0].BaselineReason)

	_, _, err = runCmd(t, "baseline", "create", dir, "--output", baselinePath)
	require.ErrorContains(t, err, "already exists")
}

func TestExpiredBaselineDoesNotSuppressViolation(t *testing.T) {
	dir := t.TempDir()
	writeNpmLicense(t, dir, "GPL-3.0")
	baselinePath := filepath.Join(dir, "accepted.json")
	_, _, err := runCmd(t, "baseline", "create", dir, "--output", baselinePath, "--expires", "2000-01-01")
	require.NoError(t, err)

	_, stderr, err := runCmd(t, "scan", dir, "--ci", "--baseline", baselinePath)
	require.ErrorContains(t, err, "policy violation")
	require.Contains(t, stderr.String(), "1 expired")
}

func writeNpmLicense(t *testing.T, dir, license string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"demo":"1.0.0"}}`), 0o644))
	lock := `{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0","license":` + strconvQuote(license) + `}}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644))
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func initGitRepository(t *testing.T, dir string) {
	t.Helper()
	runGitForTest(t, dir, "init")
	runGitForTest(t, dir, "config", "user.email", "tests@licscan.dev")
	runGitForTest(t, dir, "config", "user.name", "LicScan Tests")
}

func gitCommitAll(t *testing.T, dir, message string) {
	t.Helper()
	runGitForTest(t, dir, "add", ".")
	runGitForTest(t, dir, "commit", "-m", message)
}

func runGitForTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
}
