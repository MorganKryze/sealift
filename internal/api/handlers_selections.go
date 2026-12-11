package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// ResolveSelection checks a pip review's choices and resolves the set they
// make, answering 202 while it resolves and 200 once it is kept, with
// the set as GetSelection answers it.
func (h *Handlers) ResolveSelection(_ context.Context, req ResolveSelectionRequestObject) (ResolveSelectionResponseObject, error) {
	if req.Body == nil {
		return ResolveSelectiondefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "resolve selection", errors.New("a selection request body is required"))), nil
	}
	if missing := h.notReady(); missing != nil {
		return ResolveSelectiondefaultApplicationProblemPlusJSONResponse(toolsMissingProblem(missing)), nil
	}
	if bound := selectionBound(req.Body.Selection); bound != "" {
		return ResolveSelectiondefaultApplicationProblemPlusJSONResponse(problemBody{Body: NewProblem(http.StatusBadRequest, "selection too large", bound), StatusCode: http.StatusBadRequest}), nil
	}
	info, set, kept, err := h.Service.ResolveSelection(req.ProjectId, req.AnalysisId, req.Body.Selection)
	if err != nil {
		return ResolveSelectiondefaultApplicationProblemPlusJSONResponse(selectionProblem(err)), nil
	}
	out, err := selectionToAPI(info, set)
	if err != nil {
		return ResolveSelectiondefaultApplicationProblemPlusJSONResponse(autoProblem("resolve selection", err)), nil
	}
	if kept {
		return ResolveSelection200JSONResponse(out), nil
	}
	return ResolveSelection202JSONResponse(out), nil
}

// GetSelection answers a chosen set's record and, once it resolved, its
// set.
func (h *Handlers) GetSelection(_ context.Context, req GetSelectionRequestObject) (GetSelectionResponseObject, error) {
	info, set, err := h.Service.Selection(req.ProjectId, req.AnalysisId, req.Key)
	if err != nil {
		return GetSelectiondefaultApplicationProblemPlusJSONResponse(autoProblem("get selection", err)), nil
	}
	out, err := selectionToAPI(info, set)
	if err != nil {
		return GetSelectiondefaultApplicationProblemPlusJSONResponse(autoProblem("get selection", err)), nil
	}
	return GetSelection200JSONResponse(out), nil
}

// selectionBound is what a selection body is refused for before the
// service reads the analysis: past it, nothing is checked or allocated.
func selectionBound(sel map[string]string) string {
	if len(sel) > maxRequestEntries {
		return fmt.Sprintf("the selection names more than %d packages", maxRequestEntries)
	}
	for name, version := range sel {
		if len(name) > maxNameBytes {
			return fmt.Sprintf("a package name in the selection is longer than %d bytes", maxNameBytes)
		}
		if len(version) > maxVersionBytes {
			return fmt.Sprintf("a version in the selection is longer than %d bytes", maxVersionBytes)
		}
	}
	return ""
}

// selectionProblem is how a refused selection is answered: the rule and
// the item it names, or the bound of kept sets.
func selectionProblem(err error) problemBody {
	var refused *jobs.ErrSelectionRefused
	switch {
	case errors.As(err, &refused):
		return problemBody{Body: NewProblem(http.StatusBadRequest, "invalid selection", refused.Cause), StatusCode: http.StatusBadRequest}
	case errors.Is(err, jobs.ErrSelectionLimit):
		return problem(http.StatusConflict, "resolve selection", err)
	}
	return autoProblem("resolve selection", err)
}

func selectionToAPI(info store.SelectionInfo, set *jobs.PipSelectionSet) (PipSelection, error) {
	out := PipSelection{Key: info.Key, Selection: info.Selection, State: string(info.State), Started: info.Started, Ended: info.Ended}
	if out.Selection == nil {
		out.Selection = map[string]string{}
	}
	if info.Cause != "" {
		out.Cause = &info.Cause
	}
	if len(info.Pins) > 0 {
		pins := info.Pins
		out.Pins = &pins
	}
	if set != nil {
		data, err := json.Marshal(set)
		if err != nil {
			return PipSelection{}, err
		}
		var s PipSelectionSet
		if err := json.Unmarshal(data, &s); err != nil {
			return PipSelection{}, err
		}
		out.Set = &s
	}
	return out, nil
}
