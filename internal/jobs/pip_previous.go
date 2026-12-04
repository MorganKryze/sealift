package jobs

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// previousCrossing finds the set a pip analysis of project compares with:
// the latest done export, created before before, of a pip project whose
// name matches project's once trimmed and without case, project itself
// included. It returns that export and the set its analysis recorded, or
// nothing when no such export exists. An error means one exists and does
// not read, or the store could not be listed; it names no package.
func previousCrossing(s *store.Store, project store.Project, before time.Time) (*PipPreviousCrossing, []runner.Resolved, error) {
	projects, err := s.Projects()
	if err != nil {
		return nil, nil, err
	}
	name := strings.TrimSpace(project.Name)
	var latest *PipPreviousCrossing
	for _, p := range projects {
		if p.Ecosystem != store.Pip || !strings.EqualFold(strings.TrimSpace(p.Name), name) {
			continue
		}
		exports, err := s.Exports(p.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("list the exports of %s: %w", p.ID, err)
		}
		for _, e := range exports {
			if e.State != store.Done || !e.CreatedAt.Before(before) {
				continue
			}
			if latest == nil || e.CreatedAt.After(latest.SealedAt) || e.CreatedAt.Equal(latest.SealedAt) && e.ID > latest.ExportID {
				latest = &PipPreviousCrossing{ProjectID: p.ID, ProjectName: p.Name, ExportID: e.ID, AnalysisID: e.AnalysisID, SealedAt: e.CreatedAt}
			}
		}
	}
	if latest == nil {
		return nil, nil, nil
	}
	set, err := sealedSet(s, latest)
	if err != nil {
		return nil, nil, fmt.Errorf("the previous crossing, export %s, could not be read: %w", latest.ExportID, err)
	}
	return latest, set, nil
}

// sealedSet reads the set the analysis of crossing c recorded. Each name
// and version is checked as the import checks a manifest's, since they
// reach this analysis's scan.
func sealedSet(s *store.Store, c *PipPreviousCrossing) ([]runner.Resolved, error) {
	result, err := sealedResult(s, c)
	if err != nil {
		return nil, err
	}
	set := make([]runner.Resolved, 0, len(result.Packages))
	for i, p := range result.Packages {
		if !pip.ValidName(p.Name) || !pip.IsExactVersion(p.Version) {
			return nil, fmt.Errorf("package %d of %s has no valid name and exact version", i+1, c.AnalysisID)
		}
		set = append(set, runner.Resolved{Name: pip.Normalize(p.Name), Version: p.Version})
	}
	return set, nil
}

// lastSealedRoles is the roles the analysis of crossing c recorded, by
// normalized name, for each package it recorded some on.
func lastSealedRoles(s *store.Store, c *PipPreviousCrossing) (map[string][]PipRole, error) {
	result, err := sealedResult(s, c)
	if err != nil {
		return nil, err
	}
	roles := map[string][]PipRole{}
	for _, p := range result.Packages {
		if len(p.Roles) > 0 && pip.ValidName(p.Name) {
			roles[pip.Normalize(p.Name)] = p.Roles
		}
	}
	return roles, nil
}

// sealedResult reads the pip-result.json of crossing c's analysis, which
// must be done.
func sealedResult(s *store.Store, c *PipPreviousCrossing) (PipResult, error) {
	info, err := s.AnalysisInfo(c.ProjectID, c.AnalysisID)
	if err != nil {
		return PipResult{}, err
	}
	if info.State != store.Done {
		return PipResult{}, fmt.Errorf("its analysis %s is %s", c.AnalysisID, info.State)
	}
	if len(info.PipResult) == 0 {
		return PipResult{}, fmt.Errorf("its analysis %s has no pip-result.json", c.AnalysisID)
	}
	var result PipResult
	if err := json.Unmarshal(info.PipResult, &result); err != nil {
		return PipResult{}, fmt.Errorf("read pip-result.json of %s: %w", c.AnalysisID, err)
	}
	return result, nil
}

// pipMajorJump reports whether going from one version to another leaves
// its line, as pip.SameLine reads a line. Python makes no semver promise;
// the first segment is what PEP 440 users read as the major.
func pipMajorJump(from, to string) bool { return !pip.SameLine(from, to) }
