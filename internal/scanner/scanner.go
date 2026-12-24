package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Scanner orchestrates a set of Detectors against a project root.
//
// Detectors are independent: each one is tried in turn, and a single
// detector's error does not abort the scan — its error is appended to
// Result.Errors and the remaining detectors still run.
type Scanner struct {
	detectors []Detector
}

// New builds a Scanner with the given detectors registered.
// Order matters only for the Detectors-Run list in the Result.
func New(detectors ...Detector) *Scanner {
	return &Scanner{detectors: detectors}
}

// Register adds another detector to the scanner. Safe to call after New().
func (s *Scanner) Register(d Detector) {
	s.detectors = append(s.detectors, d)
}

// Scan runs every registered detector against rootPath and every nested
// project directory. Dependency caches and generated directories are skipped.
func (s *Scanner) Scan(rootPath string) (*Result, error) {
	absRoot, err := filepath.Abs(rootPath)
	if err != nil {
		return nil, fmt.Errorf("resolve scan path %q: %w", rootPath, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("stat scan path %q: %w", rootPath, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan path %q is not a directory", rootPath)
	}

	result := NewResult(absRoot)
	detectorSeen := make(map[string]bool)

	err = filepath.WalkDir(absRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if path != absRoot && skipScanDirectory(entry.Name()) {
			return filepath.SkipDir
		}

		s.scanDirectory(absRoot, path, result, detectorSeen)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk scan path %q: %w", rootPath, err)
	}

	return result, nil
}

func (s *Scanner) scanDirectory(root, path string, result *Result, detectorSeen map[string]bool) {
	for _, d := range s.detectors {
		found, deps, detectErr := d.Detect(path)
		if detectErr != nil {
			result.Errors = append(result.Errors,
				fmt.Sprintf("%s: %s: %s", d.Name(), relativeScanPath(root, path), detectErr.Error()))
			continue
		}
		if !found {
			continue
		}

		if !detectorSeen[d.Name()] {
			detectorSeen[d.Name()] = true
			result.Detectors = append(result.Detectors, d.Name())
		}
		for _, dep := range deps {
			if dep.Manifest != "" && !filepath.IsAbs(dep.Manifest) {
				dep.Manifest = filepath.Join(relativeScanPath(root, path), dep.Manifest)
			}
			result.Add(dep)
		}
	}
}

func relativeScanPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return rel
}

func skipScanDirectory(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "bin", "build", "coverage", "dist", "env", "node_modules", "out", "target", "vendor", "venv":
		return true
	default:
		return false
	}
}
