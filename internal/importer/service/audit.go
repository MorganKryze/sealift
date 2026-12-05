package service

import (
	"context"
	"time"

	"github.com/MorganKryze/sealift/internal/store/imports"
)

// maxAuditSpan is the longest range one audit answers: a month in any time
// zone, with a daylight saving hour to spare.
const maxAuditSpan = 32 * 24 * time.Hour

// GetAudit lists every user's imports created in a range for any signed-in
// user, with the instance's count of imports and the oldest one's time.
func (h *Handlers) GetAudit(_ context.Context, req GetAuditRequestObject) (GetAuditResponseObject, error) {
	from, to := req.Params.From, req.Params.To
	if !from.Before(to) || to.Sub(from) > maxAuditSpan {
		return GetAuditdefaultApplicationProblemPlusJSONResponse{StatusCode: 400, Body: newProblem(400, "Bad request", "the range must be a start before an end, at most 32 days apart")}, nil
	}
	if !h.auditMu.TryLock() {
		return GetAudit429ApplicationProblemPlusJSONResponse(newProblem(429, "Too many requests", "another audit is running; try again shortly")), nil
	}
	defer h.auditMu.Unlock()
	imps, more, damaged, err := h.store.Range(from, to, imports.MaxAuditImports)
	if err != nil {
		return nil, err
	}
	total, oldest, err := h.store.Census()
	if err != nil {
		return nil, err
	}
	out := Audit{From: from, To: to, Imports: make([]AuditRow, 0, len(imps)), More: more, Damaged: damaged, Total: total, Oldest: oldest}
	for _, imp := range imps {
		out.Imports = append(out.Imports, auditRowOf(imp))
	}
	return GetAudit200JSONResponse(out), nil
}

// auditRowOf is the audit's row of imp, read from its record alone. Its
// packages count comes from the store's tally: the record it gets lists none.
func auditRowOf(a imports.Audited) AuditRow {
	imp := a.Import
	packages := inNexus(imp)
	if a.Listed > 0 {
		packages = PackagesInNexus{InNexus: a.InNexus, Total: a.Listed}
	}
	_, file := archiveName(imp.Archive.Key)
	row := AuditRow{
		Id: imp.ID, Importer: imp.User, CreatedAt: imp.CreatedAt, Outcome: imp.Outcome(),
		Ecosystem: reportEcosystem(imp), File: file, Crossing: crossingNamed(imp), Packages: packages,
		Review: AuditReview{State: reviewStateOf(imp)},
	}
	switch row.Review.State {
	case ReviewStateKept:
		row.Review.Figures = figuresOf(imp)
		carried := make([]CarriedItem, 0, len(imp.Kept.Carried))
		for _, c := range imp.Kept.Carried {
			item := CarriedItem{Kind: CarriedItemKind(c.Kind), Subject: c.Subject, Reason: c.Reason}
			if len(c.IDs) > 0 {
				item.Ids = &c.IDs
			}
			if c.Moves > 0 {
				item.Moves = &c.Moves
			}
			if c.Signals > 0 {
				item.Signals = &c.Signals
			}
			if c.Facts != nil {
				item.Facts = carriedSignalsOf(c.Facts)
			}
			if c.From != "" {
				item.From = &c.From
			}
			if c.Peer != nil {
				item.Peer = &CarriedPeer{Name: c.Peer.Name, Range: c.Peer.Range, ProjectVersion: c.Peer.ProjectVersion}
			}
			carried = append(carried, item)
		}
		row.Review.Carried = &carried
		if imp.Kept.SignalsChecked {
			row.Review.SignalsChecked = &imp.Kept.SignalsChecked
		}
		if a.CarriedMore > 0 {
			row.Review.CarriedMore = &a.CarriedMore
		}
	case ReviewStateFigures:
		row.Review.Figures = figuresOf(imp)
	}
	return row
}

// carriedSignalsOf is each carried signal in the contract's shape.
func carriedSignalsOf(facts []imports.CarriedSignal) *[]CarriedSignal {
	out := make([]CarriedSignal, len(facts))
	for i, sig := range facts {
		src, f := sig.Source, sig.Fact
		out[i] = CarriedSignal{
			Kind: CarriedSignalKind(sig.Kind), Seen: sig.Seen,
			Source: SignedSignalSource{Kind: src.Kind, Host: set(src.Host), List: set(src.List), Project: set(src.Project), Crossing: set(src.Crossing)},
			Fact: CarriedFact{
				Account: set(f.Account), Role: set(f.Role), Others: set(f.Others), Attested: f.Attested,
				Repository: set(f.Repository), Like: set(f.Like), Created: set(f.Created), Script: set(f.Script),
			},
		}
	}
	return &out
}

// set points at v, or is nil for its zero value, which the record omits.
func set[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}
