package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// QueueAnalysis queues an analysis for the project, or retries the one
// the request names, leaving out the dependencies a body names or holding
// the hidden ones it pins.
func (h *Handlers) QueueAnalysis(_ context.Context, req QueueAnalysisRequestObject) (QueueAnalysisResponseObject, error) {
	if missing := h.notReady(); missing != nil {
		return QueueAnalysisdefaultApplicationProblemPlusJSONResponse(toolsMissingProblem(missing)), nil
	}
	queue := h.Service.QueueAnalysis
	if req.Params.Retry != nil {
		retry := *req.Params.Retry
		queue = func(projectID string) (store.AnalysisInfo, error) { return h.Service.RetryAnalysis(projectID, retry) }
	}
	if req.Body != nil {
		retry := ""
		if req.Params.Retry != nil {
			retry = *req.Params.Retry
		}
		switch body := *req.Body; {
		case body.Pins != nil && body.Without != nil:
			return QueueAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("queue analysis",
				fmt.Errorf("%w: a request either leaves dependencies out or pins them", jobs.ErrPin))), nil
		case body.Pins != nil:
			pins := make([]jobs.PinRequest, len(*body.Pins))
			for i, p := range *body.Pins {
				pins[i] = jobs.PinRequest{Name: p.Name, Version: p.Version, Reason: p.Reason}
			}
			queue = func(projectID string) (store.AnalysisInfo, error) {
				return h.Service.AnalyseWithPins(projectID, retry, pins)
			}
		default:
			names := []string{}
			if body.Without != nil {
				names = *body.Without
			}
			queue = func(projectID string) (store.AnalysisInfo, error) {
				return h.Service.AnalyseWithout(projectID, retry, names)
			}
		}
	}
	info, err := queue(req.ProjectId)
	if err != nil {
		return QueueAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("queue analysis", err)), nil
	}
	return QueueAnalysis202JSONResponse(analysisToAPI(info)), nil
}

// GetAnalysis returns an analysis' status and results. A queued or
// running analysis has no committed directory yet, so this checks
// Service's live tracking before falling back to the store.
func (h *Handlers) GetAnalysis(_ context.Context, req GetAnalysisRequestObject) (GetAnalysisResponseObject, error) {
	if state, _, ok := h.Service.LiveState(req.ProjectId, "analysis", req.AnalysisId); ok {
		createdAt, _ := store.JobCreatedAt(req.AnalysisId)
		return GetAnalysis200JSONResponse(Analysis{
			Id: req.AnalysisId, ProjectId: req.ProjectId, State: State(state), CreatedAt: createdAt,
		}), nil
	}
	info, err := h.Store.AnalysisInfo(req.ProjectId, req.AnalysisId)
	if err != nil {
		return GetAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("get analysis", err)), nil
	}
	return GetAnalysis200JSONResponse(analysisToAPI(info)), nil
}

// analysisLogResponse streams an analysis' log.txt as
// "text/plain; charset=utf-8" instead of buffering it into the generated
// string response: a long-running analysis' log can grow past what is
// comfortable to hold twice in memory (once on disk, once in the
// response body).
type analysisLogResponse struct {
	body io.ReadCloser
}

func (r analysisLogResponse) VisitGetAnalysisLogResponse(w http.ResponseWriter) error {
	defer r.body.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, err := io.Copy(w, r.body)
	return err
}

// GetAnalysisLog returns an analysis' full log.txt: the cause of a
// failure the step timings alone do not carry.
func (h *Handlers) GetAnalysisLog(_ context.Context, req GetAnalysisLogRequestObject) (GetAnalysisLogResponseObject, error) {
	f, err := h.Store.AnalysisLog(req.ProjectId, req.AnalysisId)
	if err != nil {
		return GetAnalysisLogdefaultApplicationProblemPlusJSONResponse(autoProblem("get analysis log", err)), nil
	}
	return analysisLogResponse{body: f}, nil
}

// DeleteAnalysis removes a committed analysis.
func (h *Handlers) DeleteAnalysis(_ context.Context, req DeleteAnalysisRequestObject) (DeleteAnalysisResponseObject, error) {
	if err := h.Store.DeleteAnalysis(req.ProjectId, req.AnalysisId); err != nil {
		return DeleteAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("delete analysis", err)), nil
	}
	return DeleteAnalysis204Response{}, nil
}

// CancelAnalysis cancels a running or queued analysis. Once Service is no
// longer tracking the id, either the job already ended or it never
// existed; the store, not Service, has the last word at that point.
func (h *Handlers) CancelAnalysis(_ context.Context, req CancelAnalysisRequestObject) (CancelAnalysisResponseObject, error) {
	_, err := h.Service.Cancel(req.ProjectId, "analysis", req.AnalysisId)
	if err == nil {
		createdAt, _ := store.JobCreatedAt(req.AnalysisId)
		return CancelAnalysis200JSONResponse(Analysis{
			Id: req.AnalysisId, ProjectId: req.ProjectId, State: Cancelled, CreatedAt: createdAt,
		}), nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return CancelAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("cancel analysis", err)), nil
	}
	info, infoErr := h.Store.AnalysisInfo(req.ProjectId, req.AnalysisId)
	if infoErr != nil {
		return CancelAnalysisdefaultApplicationProblemPlusJSONResponse(autoProblem("cancel analysis", infoErr)), nil
	}
	return CancelAnalysis200JSONResponse(analysisToAPI(info)), nil
}
