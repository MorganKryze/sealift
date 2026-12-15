package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

// LookupPackage answers what the deployment's registry or index says of
// one package: the version the instance would take, its date, publisher
// and licence.
func (h *Handlers) LookupPackage(ctx context.Context, req LookupPackageRequestObject) (LookupPackageResponseObject, error) {
	if req.Body == nil {
		return LookupPackagedefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "look up a package", errors.New("the request has no body"))), nil
	}
	in := jobs.LookupRequest{Ecosystem: store.Ecosystem(req.Body.Ecosystem), Name: req.Body.Name}
	if req.Body.Project != nil {
		in.ProjectID = *req.Body.Project
	}
	if req.Body.Version != nil {
		in.Version = *req.Body.Version
	}
	got, err := h.Service.Lookup(ctx, in)
	if errors.Is(err, jobs.ErrLookupRequest) {
		return LookupPackagedefaultApplicationProblemPlusJSONResponse(problem(http.StatusBadRequest, "look up a package", err)), nil
	}
	if err != nil {
		return LookupPackagedefaultApplicationProblemPlusJSONResponse(autoProblem("look up a package", err)), nil
	}
	return LookupPackage200JSONResponse(lookupToAPI(got)), nil
}

func lookupToAPI(l jobs.Lookup) Lookup {
	out := Lookup{
		Name:      l.Name,
		Ecosystem: Ecosystem(l.Ecosystem),
		State:     LookupState(l.State),
		Publisher: LookupPublisher{State: LookupPublisherState(l.Publisher.State), Name: nonEmpty(l.Publisher.Name)},
		Licence:   LookupLicence{State: LookupLicenceState(l.Licence.State), Expression: nonEmpty(l.Licence.Expression)},
		Rule:      nonEmpty(l.Rule),
		Version:   nonEmpty(l.Version),
		Accepted:  nonEmpty(l.Accepted),
	}
	if t, err := time.Parse(time.RFC3339, l.Published); err == nil {
		out.Published = &t
	}
	if len(l.Majors) > 0 {
		out.Majors = &l.Majors
	}
	// jobs.Tree carries the contract's field names, so its JSON is the
	// answer's.
	if l.Tree != nil {
		var tree LookupTree
		if raw, err := json.Marshal(l.Tree); err == nil && json.Unmarshal(raw, &tree) == nil {
			out.Tree = &tree
		}
	}
	// The signals and the entries carry the contract's field names too.
	// checkedAt says the signals were read, so signals that do not map
	// leave it out with them.
	mapped := l.Signals == nil
	if l.Signals != nil {
		var signals []PackageSignal
		if raw, err := json.Marshal(l.Signals); err == nil && json.Unmarshal(raw, &signals) == nil {
			out.Signals, mapped = &signals, true
		}
	}
	if r := l.Refused; r != nil {
		refusal := LookupRefusal{Kind: LookupRefusalKind(r.Kind), Python: nonEmpty(r.Python), Platform: nonEmpty(r.Platform), Alternative: nonEmpty(r.Alternative),
			RequiresPython: nonEmpty(r.RequiresPython), LowestPython: nonEmpty(r.LowestPython)}
		if r.Files != "" {
			files := LookupRefusalFiles(r.Files)
			refusal.Files = &files
		}
		var entries []MaliciousEntry
		if raw, err := json.Marshal(r.Entries); err == nil && json.Unmarshal(raw, &entries) == nil && len(entries) > 0 {
			refusal.Entries = &entries
		}
		out.Refused = &refusal
	}
	if t, err := time.Parse(time.RFC3339, l.CheckedAt); err == nil && mapped {
		out.CheckedAt = &t
	}
	return out
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
