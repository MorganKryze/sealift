package api

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// QueueExport queues an export of one analysis with a version selection.
func (h *Handlers) QueueExport(_ context.Context, req QueueExportRequestObject) (QueueExportResponseObject, error) {
	if refused := h.exportRefused("queue export", req.Body); refused != nil {
		return QueueExportdefaultApplicationProblemPlusJSONResponse(*refused), nil
	}
	info, err := h.Service.QueueExport(req.ProjectId, req.AnalysisId, exportRequestOf(*req.Body))
	if err != nil {
		return QueueExportdefaultApplicationProblemPlusJSONResponse(exportProblem(err)), nil
	}
	return QueueExport202JSONResponse(exportToAPI(info)), nil
}

// exportRefused is what QueueExport and CheckReview refuse before the
// service reads anything, in this order: no body, tools not ready, a body
// past its bounds. nil lets the request go on.
func (h *Handlers) exportRefused(op string, body *ExportRequest) *problemBody {
	if body == nil {
		p := problem(http.StatusBadRequest, op, errors.New("an export request body is required"))
		return &p
	}
	if missing := h.notReady(); missing != nil {
		p := toolsMissingProblem(missing)
		return &p
	}
	if bound := exportRequestBound(*body); bound != "" {
		return &problemBody{Body: NewProblem(http.StatusBadRequest, "export request too large", bound), StatusCode: http.StatusBadRequest}
	}
	return nil
}

// exportRequestOf is the jobs request a body asks for.
func exportRequestOf(body ExportRequest) jobs.ExportRequest {
	out := jobs.ExportRequest{
		Selection:      body.Selection,
		IncludeProject: body.IncludeProject != nil && *body.IncludeProject,
	}
	if body.Reasons != nil {
		for _, r := range *body.Reasons {
			out.Reasons = append(out.Reasons, jobs.Reason{Kind: jobs.ReasonKind(r.Kind), Dependencies: r.Dependencies, Text: r.Text})
		}
	}
	return out
}

// exportProblem is how the export answers a request it refuses.
func exportProblem(err error) problemBody {
	var invalid *jobs.ErrInvalidSelection
	if errors.As(err, &invalid) {
		return invalidSelectionProblem(invalid.Bad)
	}
	var reasons *jobs.ErrInvalidReasons
	if errors.As(err, &reasons) {
		p := NewProblem(http.StatusBadRequest, "invalid export reasons", strings.Join(reasons.Problems, "; "))
		return problemBody{Body: p, StatusCode: http.StatusBadRequest}
	}
	return autoProblem("queue export", err)
}

// CheckReview answers what QueueExport would say of the same body, from
// the export's own checks, and the lists the seal would sign. It refuses
// what the export refuses before the service, with the same answer; a
// refusal of the service before the reasons is its one cause, worded as
// the export words it.
func (h *Handlers) CheckReview(_ context.Context, req CheckReviewRequestObject) (CheckReviewResponseObject, error) {
	if refused := h.exportRefused("check review", req.Body); refused != nil {
		return CheckReviewdefaultApplicationProblemPlusJSONResponse(*refused), nil
	}
	check, err := h.Service.CheckExport(req.ProjectId, req.AnalysisId, exportRequestOf(*req.Body))
	if err != nil {
		refused := exportProblem(err)
		if refused.StatusCode != http.StatusBadRequest && refused.StatusCode != http.StatusConflict {
			return CheckReviewdefaultApplicationProblemPlusJSONResponse(refused), nil
		}
		cause := refused.Body.Title
		if refused.Body.Detail != nil {
			cause = *refused.Body.Detail
		}
		return CheckReview200JSONResponse(reviewCheckToAPI(jobs.ReviewCheck{Refusals: []string{cause}}, false)), nil
	}
	return CheckReview200JSONResponse(reviewCheckToAPI(check, check.Ready())), nil
}

// maxCheckEntries bounds each list of a check's answer.
const maxCheckEntries = 10_000

func reviewCheckToAPI(c jobs.ReviewCheck, ready bool) ReviewCheck {
	out := ReviewCheck{
		Ready:          ready,
		Needs:          []ReasonNeed{},
		Refusals:       bounded(c.Refusals),
		ReasonProblems: bounded(c.ReasonProblems),
		Signed:         ReviewSigned{Added: []SignedAdded{}, Moves: []SignedMove{}, Peers: []SignedPeer{}},
	}
	for _, n := range bounded(c.Needs) {
		need := ReasonNeed{Kind: string(n.Kind), Dependencies: n.Dependencies, Version: n.Version, Covered: n.Covered}
		need.From, need.Peer, need.PeerVersion, need.Group = optional(n.From), optional(n.Peer), optional(n.PeerVersion), optional(n.Group)
		if len(n.CVEs) > 0 {
			need.Cves = &n.CVEs
		}
		out.Needs = append(out.Needs, need)
	}
	for _, a := range bounded(c.Review.Added) {
		out.Signed.Added = append(out.Signed.Added, SignedAdded{Name: a.Name, Version: a.Version, Via: optional(a.Via)})
	}
	for _, j := range c.Review.Jumps {
		for _, m := range j.Packages {
			out.Signed.Moves = append(out.Signed.Moves, SignedMove{Name: m.Name, From: m.From, To: m.To, Jump: true})
		}
	}
	for _, u := range c.Review.Updates {
		out.Signed.Moves = append(out.Signed.Moves, SignedMove{Name: u.Name, From: u.From, To: u.To})
	}
	out.Signed.Moves = bounded(out.Signed.Moves)
	for _, p := range bounded(c.Review.Peers) {
		out.Signed.Peers = append(out.Signed.Peers, SignedPeer{Dependency: p.Dependency, Version: p.Version, Peer: p.Peer, Range: p.Range, ProjectVersion: p.ProjectVersion})
	}
	return out
}

// bounded keeps the first maxCheckEntries of items, never nil.
func bounded[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items[:min(len(items), maxCheckEntries)]
}

// optional is s as an optional field, absent when empty.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// GetExport returns an export's status and files. A queued or running
// export has no committed directory yet, so this checks Service's live
// tracking before falling back to the store.
func (h *Handlers) GetExport(_ context.Context, req GetExportRequestObject) (GetExportResponseObject, error) {
	if state, analysisID, ok := h.Service.LiveState(req.ProjectId, "export", req.ExportId); ok {
		createdAt, _ := store.JobCreatedAt(req.ExportId)
		return GetExport200JSONResponse(Export{
			Id: req.ExportId, ProjectId: req.ProjectId, AnalysisId: analysisID, State: State(state), CreatedAt: createdAt,
		}), nil
	}
	info, err := h.Store.ExportInfo(req.ProjectId, req.ExportId)
	if err != nil {
		return GetExportdefaultApplicationProblemPlusJSONResponse(autoProblem("get export", err)), nil
	}
	return GetExport200JSONResponse(exportToAPI(info)), nil
}

// CancelExport cancels a running or queued export. Once Service is no
// longer tracking the id, either the job already ended or it never
// existed; the store, not Service, has the last word at that point.
func (h *Handlers) CancelExport(_ context.Context, req CancelExportRequestObject) (CancelExportResponseObject, error) {
	analysisID, err := h.Service.Cancel(req.ProjectId, "export", req.ExportId)
	if err == nil {
		createdAt, _ := store.JobCreatedAt(req.ExportId)
		return CancelExport200JSONResponse(Export{
			Id: req.ExportId, ProjectId: req.ProjectId, AnalysisId: analysisID, State: Cancelled, CreatedAt: createdAt,
		}), nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return CancelExportdefaultApplicationProblemPlusJSONResponse(autoProblem("cancel export", err)), nil
	}
	info, infoErr := h.Store.ExportInfo(req.ProjectId, req.ExportId)
	if infoErr != nil {
		return CancelExportdefaultApplicationProblemPlusJSONResponse(autoProblem("cancel export", infoErr)), nil
	}
	return CancelExport200JSONResponse(exportToAPI(info)), nil
}

// DeleteExport removes a committed export.
func (h *Handlers) DeleteExport(_ context.Context, req DeleteExportRequestObject) (DeleteExportResponseObject, error) {
	if err := h.Store.DeleteExport(req.ProjectId, req.ExportId); err != nil {
		return DeleteExportdefaultApplicationProblemPlusJSONResponse(autoProblem("delete export", err)), nil
	}
	return DeleteExport204Response{}, nil
}

// DownloadExportFile streams one file of a finished export.
func (h *Handlers) DownloadExportFile(_ context.Context, req DownloadExportFileRequestObject) (DownloadExportFileResponseObject, error) {
	f, err := h.Store.ExportFile(req.ProjectId, req.ExportId, req.Name)
	if err != nil {
		return DownloadExportFiledefaultApplicationProblemPlusJSONResponse(autoProblem("download export file", err)), nil
	}
	var size int64
	if st, statErr := f.Stat(); statErr == nil {
		size = st.Size()
	}
	return DownloadExportFile200ApplicationoctetStreamResponse{Body: f, ContentLength: size}, nil
}

// requirementLimit bounds one rewritten file read back: the manifest's
// bound for all of them, which no single file passes.
const requirementLimit = archive.MaxRequirementsBytes

// readRequirement reads one rewritten file of an export, bounded.
func (h *Handlers) readRequirement(projectID, exportID, name string) ([]byte, error) {
	f, err := h.Store.ExportRequirement(projectID, exportID, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, requirementLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read requirements file: %w", err)
	}
	if len(data) > requirementLimit {
		return nil, fmt.Errorf("requirements file passes %d bytes", requirementLimit)
	}
	return data, nil
}

func attachment(name string) *string {
	v := mime.FormatMediaType("attachment", map[string]string{"filename": name})
	return &v
}

// DownloadExportRequirement serves one requirements file a pip export
// rewrote, as a plain text attachment.
func (h *Handlers) DownloadExportRequirement(_ context.Context, req DownloadExportRequirementRequestObject) (DownloadExportRequirementResponseObject, error) {
	data, err := h.readRequirement(req.ProjectId, req.ExportId, req.Name)
	if err != nil {
		return DownloadExportRequirementdefaultApplicationProblemPlusJSONResponse(autoProblem("download requirements file", err)), nil
	}
	return DownloadExportRequirement200TextResponse{
		Body:    string(data),
		Headers: DownloadExportRequirement200ResponseHeaders{ContentDisposition: attachment(req.Name)},
	}, nil
}

// DownloadExportRequirementsZip serves every requirements file a pip
// export rewrote as one zip, under their own names.
func (h *Handlers) DownloadExportRequirementsZip(_ context.Context, req DownloadExportRequirementsZipRequestObject) (DownloadExportRequirementsZipResponseObject, error) {
	fail := func(err error) (DownloadExportRequirementsZipResponseObject, error) {
		return DownloadExportRequirementsZipdefaultApplicationProblemPlusJSONResponse(autoProblem("download requirements files", err)), nil
	}
	info, err := h.Store.ExportInfo(req.ProjectId, req.ExportId)
	if err != nil {
		return fail(err)
	}
	// An index that does not read says nothing about what the seal
	// rewrote, so it answers 500 with its cause rather than 404.
	if info.RequirementsErr != nil {
		return fail(info.RequirementsErr)
	}
	if info.Requirements == nil || len(info.Requirements.Files) == 0 {
		return fail(store.ErrNotFound)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, file := range info.Requirements.Files {
		data, err := h.readRequirement(req.ProjectId, req.ExportId, file.Name)
		if err != nil {
			return fail(err)
		}
		w, err := zw.Create(file.Name)
		if err != nil {
			return fail(err)
		}
		if _, err := w.Write(data); err != nil {
			return fail(err)
		}
	}
	if err := zw.Close(); err != nil {
		return fail(err)
	}
	return DownloadExportRequirementsZip200ApplicationzipResponse{
		Body:          &buf,
		ContentLength: int64(buf.Len()),
		Headers:       DownloadExportRequirementsZip200ResponseHeaders{ContentDisposition: attachment("requirements.zip")},
	}, nil
}
