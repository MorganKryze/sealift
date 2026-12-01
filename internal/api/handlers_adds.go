package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// QueueAdd queues the analysis of packages added alone or to a project.
func (h *Handlers) QueueAdd(_ context.Context, req QueueAddRequestObject) (QueueAddResponseObject, error) {
	if missing := h.notReady(); missing != nil {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(toolsMissingProblem(missing)), nil
	}
	if req.Body == nil {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "queue an add", errors.New("the request has no body"))), nil
	}
	in := jobs.AddRequest{Ecosystem: store.Ecosystem(req.Body.Ecosystem), Packages: pinsOf(req.Body.Packages)}
	if req.Body.Project != nil {
		in.ProjectID = *req.Body.Project
	}
	if req.Body.Moves != nil {
		in.Moves = pinsOf(*req.Body.Moves)
	}
	project, info, err := h.Service.QueueAdd(in)
	if errors.Is(err, jobs.ErrAddRequest) {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "queue an add", err)), nil
	}
	if err != nil {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(autoProblem("queue an add", err)), nil
	}
	return QueueAdd201JSONResponse{Project: projectToAPI(project, []store.AnalysisInfo{info}, nil), Analysis: analysisToAPI(info)}, nil
}

func pinsOf(pins []Pin) []jobs.Pin {
	out := make([]jobs.Pin, len(pins))
	for i, p := range pins {
		out[i] = jobs.Pin{Name: p.Name, Version: p.Version}
	}
	return out
}
