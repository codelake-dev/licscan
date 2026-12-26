package scanner

import (
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
)

const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeChanged = "changed"
)

type DependencySnapshot struct {
	Version string `json:"version"`
	License string `json:"license"`
	Verdict string `json:"verdict,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type Change struct {
	Type         string              `json:"type"`
	Package      string              `json:"package"`
	Ecosystem    string              `json:"ecosystem"`
	Manifest     string              `json:"manifest,omitempty"`
	Before       *DependencySnapshot `json:"before,omitempty"`
	After        *DependencySnapshot `json:"after,omitempty"`
	NewViolation bool                `json:"new_violation"`
}

type DiffSummary struct {
	Added         int `json:"added"`
	Removed       int `json:"removed"`
	Changed       int `json:"changed"`
	NewViolations int `json:"new_violations"`
}

type DiffResult struct {
	Base    string      `json:"base"`
	Head    string      `json:"head"`
	Changes []Change    `json:"changes"`
	Summary DiffSummary `json:"summary"`
}

func Compare(base, head *Result, baseRef, headRef string) *DiffResult {
	result := &DiffResult{Base: baseRef, Head: headRef, Changes: []Change{}}
	baseByKey := dependencyIndex(base)
	headByKey := dependencyIndex(head)
	keys := make(map[string]bool, len(baseByKey)+len(headByKey))
	for key := range baseByKey {
		keys[key] = true
	}
	for key := range headByKey {
		keys[key] = true
	}

	for key := range keys {
		before, existed := baseByKey[key]
		after, exists := headByKey[key]
		change := Change{NewViolation: false}
		switch {
		case !existed:
			change.Type = ChangeAdded
			change.Package = after.Name
			change.Ecosystem = after.Ecosystem
			change.Manifest = after.Manifest
			change.After = snapshotPointer(after)
			change.NewViolation = isDenied(after.Verdict)
		case !exists:
			change.Type = ChangeRemoved
			change.Package = before.Name
			change.Ecosystem = before.Ecosystem
			change.Manifest = before.Manifest
			change.Before = snapshotPointer(before)
		default:
			beforeSnapshot := snapshot(before)
			afterSnapshot := snapshot(after)
			if reflect.DeepEqual(beforeSnapshot, afterSnapshot) {
				continue
			}
			change.Type = ChangeChanged
			change.Package = after.Name
			change.Ecosystem = after.Ecosystem
			change.Manifest = after.Manifest
			change.Before = &beforeSnapshot
			change.After = &afterSnapshot
			change.NewViolation = isDenied(after.Verdict) && !isDenied(before.Verdict)
		}
		result.Changes = append(result.Changes, change)
		result.addToSummary(change)
	}

	sort.Slice(result.Changes, func(i, j int) bool {
		left := fmt.Sprintf("%s/%s/%s", result.Changes[i].Ecosystem, result.Changes[i].Package, result.Changes[i].Manifest)
		right := fmt.Sprintf("%s/%s/%s", result.Changes[j].Ecosystem, result.Changes[j].Package, result.Changes[j].Manifest)
		return left < right
	})
	return result
}

func (r *DiffResult) addToSummary(change Change) {
	switch change.Type {
	case ChangeAdded:
		r.Summary.Added++
	case ChangeRemoved:
		r.Summary.Removed++
	case ChangeChanged:
		r.Summary.Changed++
	}
	if change.NewViolation {
		r.Summary.NewViolations++
	}
}

func dependencyIndex(result *Result) map[string]Dependency {
	index := make(map[string]Dependency)
	if result == nil {
		return index
	}
	for _, dep := range result.Dependencies {
		key := fmt.Sprintf("%s\x00%s\x00%s", dep.Ecosystem, dep.Name, filepath.ToSlash(dep.Manifest))
		index[key] = dep
	}
	return index
}

func snapshot(dep Dependency) DependencySnapshot {
	return DependencySnapshot{
		Version: dep.Version,
		License: dep.PrimaryLicense(),
		Verdict: dep.Verdict,
		Reason:  dep.Reason,
	}
}

func snapshotPointer(dep Dependency) *DependencySnapshot {
	value := snapshot(dep)
	return &value
}

func isDenied(verdict string) bool {
	return verdict == "deny" || verdict == "incompatible"
}
