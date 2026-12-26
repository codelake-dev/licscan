package cli

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func snapshotGitRevision(projectPath, ref string) (string, func(), error) {
	absPath, err := filepath.Abs(projectPath)
	if err != nil {
		return "", nil, fmt.Errorf("resolve project path: %w", err)
	}
	absPath, err = filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", nil, fmt.Errorf("resolve project path symlinks: %w", err)
	}
	rootBytes, err := runGit(absPath, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil, err
	}
	gitRoot, err := filepath.EvalSymlinks(strings.TrimSpace(rootBytes))
	if err != nil {
		return "", nil, fmt.Errorf("resolve git root symlinks: %w", err)
	}
	relativePath, err := filepath.Rel(gitRoot, absPath)
	if err != nil || relativePath == ".." || strings.HasPrefix(relativePath, ".."+string(filepath.Separator)) {
		return "", nil, fmt.Errorf("project path %s is outside git root %s", absPath, gitRoot)
	}
	commit, err := resolveDiffBase(absPath, ref)
	if err != nil {
		return "", nil, err
	}
	tempDir, err := os.MkdirTemp("", "licscan-diff-*")
	if err != nil {
		return "", nil, fmt.Errorf("create snapshot directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tempDir) }
	if err := extractGitRevision(gitRoot, commit, tempDir); err != nil {
		cleanup()
		return "", nil, err
	}
	return filepath.Join(tempDir, relativePath), cleanup, nil
}

func resolveDiffBase(projectPath, ref string) (string, error) {
	if parts := strings.Split(ref, "..."); len(parts) == 2 {
		output, err := runGit(projectPath, "merge-base", parts[0], parts[1])
		if err != nil {
			return "", fmt.Errorf("resolve comparison base %q: %w", ref, err)
		}
		return strings.TrimSpace(output), nil
	}
	if parts := strings.Split(ref, ".."); len(parts) == 2 {
		ref = parts[0]
	}
	output, err := runGit(projectPath, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve git revision %q: %w", ref, err)
	}
	return strings.TrimSpace(output), nil
}

func runGit(dir string, args ...string) (string, error) {
	gitArgs := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", gitArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), message)
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(output), nil
}

func extractGitRevision(gitRoot, commit, destination string) error {
	cmd := exec.Command("git", "-C", gitRoot, "archive", "--format=tar", commit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("read git snapshot: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git archive: %w", err)
	}
	extractErr := extractTar(stdout, destination)
	waitErr := cmd.Wait()
	if extractErr != nil {
		return fmt.Errorf("extract git snapshot: %w", extractErr)
	}
	if waitErr != nil {
		message := strings.TrimSpace(stderr.String())
		return fmt.Errorf("git archive %s: %s", commit, message)
	}
	return nil
}

func extractTar(reader io.Reader, destination string) error {
	tarReader := tar.NewReader(reader)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		cleanName := filepath.Clean(header.Name)
		if cleanName == "." || filepath.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		target := filepath.Join(destination, cleanName)
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(file, tarReader, header.Size)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
}
