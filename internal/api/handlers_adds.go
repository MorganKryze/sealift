package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// QueueAdd queues the analysis of packages added alone or to a project.
func (h *Handlers) QueueAdd(ctx context.Context, req QueueAddRequestObject) (QueueAddResponseObject, error) {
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
	project, info, err := h.Service.QueueAdd(ctx, in)
	if errors.Is(err, jobs.ErrAddRequest) || errors.Is(err, jobs.ErrAddRefused) {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "queue an add", err)), nil
	}
	if err != nil {
		return QueueAdddefaultApplicationProblemPlusJSONResponse(autoProblem("queue an add", err)), nil
	}
	analyses, exports := []store.AnalysisInfo{info}, []store.ExportInfo(nil)
	if h.afterQueueAdd != nil {
		h.afterQueueAdd(project.ID, info.ID)
	}
	if in.ProjectID != "" {
		// The add is queued: a read that fails here answers it alone.
		earlier, aerr := h.Store.Analyses(project.ID)
		done, eerr := h.Store.Exports(project.ID)
		if err := errors.Join(aerr, eerr); err != nil {
			slog.Warn("api: read the crossings of a project an add joins", "project", project.ID, "error", err)
		} else {
			// A job that already ended is listed with its queued answer.
			earlier = slices.DeleteFunc(earlier, func(a store.AnalysisInfo) bool { return a.ID == info.ID })
			analyses, exports = append(analyses, earlier...), done
		}
	}
	return QueueAdd201JSONResponse{Project: projectToAPI(project, analyses, exports), Analysis: analysisToAPI(info)}, nil
}

func pinsOf(pins []Pin) []jobs.Pin {
	out := make([]jobs.Pin, len(pins))
	for i, p := range pins {
		out[i] = jobs.Pin{Name: p.Name, Version: p.Version}
	}
	return out
}
