package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
	"github.com/MorganKryze/sealift/internal/importer/s3"
	"github.com/MorganKryze/sealift/internal/store/imports"
)

// maxETagBytes caps an ETag MinIO sends before it is stored: 200 bytes.
const maxETagBytes = 200

var hexSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// validETag reports whether MinIO's ETag is a short run of printable ASCII.
func validETag(etag string) bool {
	if etag == "" || len(etag) > maxETagBytes {
		return false
	}
	for i := 0; i < len(etag); i++ {
		if etag[i] < 0x20 || etag[i] > 0x7e {
			return false
		}
	}
	return true
}

func newProblem(status int, title, detail string) Problem {
	return Problem{Type: ptr("about:blank"), Title: title, Status: status, Detail: ptr(detail)}
}

// problem carries an answer until a handler turns it into its own response type.
type problem struct {
	status int
	body   Problem
}

func notFound() problem {
	return problem{status: 404, body: newProblem(404, "Not found", "no such archive in your folder")}
}

func conflict(detail string, id *string) StartImport409ApplicationProblemPlusJSONResponse {
	return StartImport409ApplicationProblemPlusJSONResponse(ImportConflict{
		Type: ptr("about:blank"), Title: "Cannot start this import", Status: 409, Detail: &detail, ImportId: id,
	})
}

// minioProblem is the 502 answer for a MinIO failure; MinIO's text is cleaned and cut.
func (h *Handlers) minioProblem(what string, err error) problem {
	h.log.Warn("MinIO failed", "while", what, "error", cleanText(err.Error()))
	return problem{status: 502, body: newProblem(502, "MinIO failed", cleanText("MinIO could not "+what+": "+err.Error()))}
}

// StartImport queues an import of one archive in the user's own folder.
func (h *Handlers) StartImport(ctx context.Context, req StartImportRequestObject) (StartImportResponseObject, error) {
	user := userFrom(ctx)
	fail := func(p problem) (StartImportResponseObject, error) {
		return StartImportdefaultApplicationProblemPlusJSONResponse{StatusCode: p.status, Body: p.body}, nil
	}
	if req.Body == nil {
		return fail(problem{status: 400, body: newProblem(400, "Bad request", "the request needs an archive key")})
	}
	key := req.Body.Archive
	// The key is checked before any MinIO request: anything outside the user's
	// folder answers 404 as if the archive did not exist.
	if err := ArchiveKey(key); err != nil {
		h.log.Info("refused a start", "user", user, "check", "key")
		return fail(notFound())
	}
	expected := ""
	if s := req.Body.ExpectedSha256; s != nil && *s != "" {
		if !hexSHA256.MatchString(*s) {
			return fail(problem{status: 400, body: newProblem(400, "Bad request", "expectedSha256 must be 64 hex digits")})
		}
		expected = strings.ToLower(*s)
	}
	if h.objects == nil {
		return conflict("MinIO is not configured: the settings file has no minio section", nil), nil
	}

	bucket := bucketOf(user)
	archive, manifest, signature, refusal := h.checkArchive(ctx, bucket, key)
	if refusal != nil {
		if refusal.status == 409 {
			return conflict(*refusal.body.Detail, nil), nil
		}
		return fail(*refusal)
	}

	h.startMu.Lock()
	defer h.startMu.Unlock()
	existing, err := h.store.List(user)
	if err != nil {
		return nil, err
	}
	// Every match is read, newest first, so a newer refused import does not
	// hide an older unfinished one.
	for _, imp := range existing {
		// A replaced manifest or signature makes another import: a refusal for it must not block the objects now in MinIO.
		if imp.Archive.Key != archive.Key || imp.Archive.ETag != archive.ETag || imp.Manifest.ETag != manifest.ETag || sigOf(imp).ETag != signature.ETag {
			continue
		}
		switch imp.Outcome() {
		case importer.OutcomeComplete, importer.OutcomeRefused:
			// A complete import did its work and a refused latest attempt published and removed nothing.
		default:
			return conflict("this archive already has an import that has not completed; read it or retry it", &imp.ID), nil
		}
	}
	imp, err := h.store.Create(user, archive, manifest, &signature, expected)
	if err != nil {
		return nil, err
	}
	if !h.submit(user, imp.ID) {
		return fail(h.stopping(user, imp.ID))
	}
	out, err := h.answer(imp)
	if err != nil {
		return nil, err
	}
	return StartImport202JSONResponse(out), nil
}

// checkArchive confirms that the key is an importable archive in the user's
// folder and returns it, its manifest and the manifest's signature as MinIO
// describes them now.
func (h *Handlers) checkArchive(ctx context.Context, bucket, key string) (archive, manifest, signature imports.Object, refusal *problem) {
	fail := func(p problem) (imports.Object, imports.Object, imports.Object, *problem) {
		return imports.Object{}, imports.Object{}, imports.Object{}, &p
	}
	ctx, cancel := context.WithTimeout(ctx, minioCallTimeout)
	defer cancel()
	folder := path.Dir(key) + "/"
	listing, err := h.objects.List(ctx, bucket, folder, MaxListed)
	switch {
	case s3.IsNoBucket(err):
		return fail(notFound())
	case err != nil:
		return fail(h.minioProblem("list the archives", err))
	}
	eco, _ := FolderOf(key)
	var found *Archive
	for _, a := range pair(listing.Objects, folderFor(eco), eco) {
		if a.Key == key {
			found = &a
			break
		}
	}
	switch {
	case found == nil:
		return fail(notFound())
	case !found.Importable:
		return fail(problem{status: 409, body: newProblem(409, "Cannot start this import", *found.Reason)})
	}
	var objs [3]imports.Object
	for i, k := range []string{key, folder + manifestName, folder + signatureName} {
		o, err := h.objects.Head(ctx, bucket, k)
		switch {
		case errors.Is(err, s3.ErrNotFound):
			return fail(notFound())
		case err != nil:
			return fail(h.minioProblem("read the archive's description", err))
		case !validETag(o.ETag):
			return fail(h.minioProblem("describe the archive", errors.New("it sent an ETag the service cannot use")))
		}
		objs[i] = imports.Object{Key: k, ETag: o.ETag, Size: o.Size}
	}
	return objs[0], objs[1], objs[2], nil
}

// ListImports lists the user's imports, newest first.
func (h *Handlers) ListImports(ctx context.Context, _ ListImportsRequestObject) (ListImportsResponseObject, error) {
	imps, err := h.store.List(userFrom(ctx))
	if err != nil {
		return nil, err
	}
	out := ImportList{Imports: make([]Import, 0, len(imps))}
	for _, imp := range imps {
		api, err := h.answer(imp)
		if err != nil {
			return nil, err
		}
		out.Imports = append(out.Imports, api)
	}
	return ListImports200JSONResponse(out), nil
}

// requirementsUnread is what an import's page shows when the index of its
// kept requirements files does not read.
const requirementsUnread = "requirements.json does not read"

// GetImport reads one of the user's imports. Another user's id is a missing one.
func (h *Handlers) GetImport(ctx context.Context, req GetImportRequestObject) (GetImportResponseObject, error) {
	// The store checks the id's shape before it joins any path.
	imp, err := h.store.Get(userFrom(ctx), req.ImportId)
	if errors.Is(err, imports.ErrNotFound) {
		return GetImportdefaultApplicationProblemPlusJSONResponse{StatusCode: 404, Body: newProblem(404, "Not found", "no such import")}, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := h.answer(imp)
	if err != nil {
		return nil, err
	}
	// Only this answer, to the import's own user, names the kept files.
	// When their index does not read, the page says so and names the
	// files still on disk, which it cannot serve.
	files, problem, err := h.store.Requirements(imp.User, imp.ID)
	notRead := ""
	if err != nil {
		h.log.Warn("could not read the kept requirements files", "user", imp.User, "id", imp.ID, "error", cleanText(err.Error()))
		files, problem, notRead = nil, "", requirementsUnread
		if onDisk, err := h.store.RequirementsOnDisk(imp.User, imp.ID); err == nil {
			files = onDisk
		}
	}
	if len(files) > 0 || problem != "" || notRead != "" {
		kept := &ImportRequirements{Files: make([]ImportRequirementsFile, len(files))}
		for i, f := range files {
			kept.Files[i] = ImportRequirementsFile{Name: f.Name, Size: f.Size}
		}
		if problem != "" {
			kept.Problem = &problem
		}
		if notRead != "" {
			kept.NotRead = &notRead
		}
		out.Requirements = kept
	}
	return GetImport200JSONResponse(out), nil
}

// DownloadImportRequirement serves one requirements file the import keeps,
// as a plain text attachment, to the import's user.
func (h *Handlers) DownloadImportRequirement(ctx context.Context, req DownloadImportRequirementRequestObject) (DownloadImportRequirementResponseObject, error) {
	// The store checks the id and the name before it joins any path.
	f, err := h.store.Requirement(userFrom(ctx), req.ImportId, req.Name)
	if errors.Is(err, imports.ErrNotFound) {
		return DownloadImportRequirementdefaultApplicationProblemPlusJSONResponse{StatusCode: 404, Body: newProblem(404, "Not found", "no such requirements file")}, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": req.Name})
	return DownloadImportRequirement200TextplainCharsetUtf8Response{
		Body:          f,
		ContentLength: info.Size(),
		Headers:       DownloadImportRequirement200ResponseHeaders{ContentDisposition: &disposition},
	}, nil
}

// serviceReason begins the reason of a refusal no check made: the
// service's own failure, never the archive's.
const serviceReason = "could not check the archive: "

// otherKeyReason begins archive.CheckSignature's refusal of a manifest
// signed by a key this side does not trust.
const otherKeyReason = "the manifest is signed by another key"

// expectedRefusal is archive.Verify's whole refusal of an archive that
// matched its manifest and differs only from the typed sha256.
var expectedRefusal = regexp.MustCompile(`^archive sha256 [0-9a-f]{64} differs from the expected sha256 [0-9a-f]{64}$`)

// againOf is why the refused attempt a may run again on the same files,
// from its record and the key sha256 the service trusts now; "" when a did
// not end refused or the archive, its manifest or its signature caused it.
func againOf(a imports.Attempt, trusted string) ImportAgain {
	if a.Outcome != importer.OutcomeRefused {
		return ""
	}
	reason, recorded := a.Report.Reason, a.Report.PublicKeySHA256
	switch {
	case strings.HasPrefix(reason, otherKeyReason):
		// Only a key on record may read as changed: sealift 0.7.0 recorded none.
		if lowerHex64.MatchString(recorded) && lowerHex64.MatchString(trusted) && recorded != trusted {
			return Key
		}
	case strings.HasPrefix(reason, serviceReason):
		return Service
	case expectedRefusal.MatchString(reason):
		return ExpectedSha256
	}
	return ""
}

// answer is the contract's shape of imp, with its rank in the queue while its
// latest attempt waits there, and why it may run again once refused.
func (h *Handlers) answer(imp imports.Import) (Import, error) {
	out, err := toImport(imp)
	if err != nil {
		return Import{}, err
	}
	if n := len(imp.Attempts); n > 0 {
		if again := againOf(imp.Attempts[n-1], h.settings.PublicKeySHA256); again != "" {
			out.Again = &again
		}
	}
	if imp.Outcome() == string(imports.StatusQueued) {
		if n, ok := h.store.Ahead(imp.User, imp.ID); ok {
			out.QueueAhead = &n
		}
	}
	return out, nil
}

// toImport turns a stored import into the contract's shape. The record and
// the contract share their field names, so the record's JSON is the contract's.
// A report that names no ecosystem, as every npm report and every report
// written before the manifest is read, takes its archive's folder's; python
// and glibc are sent empty when the report has none.
func toImport(imp imports.Import) (Import, error) {
	b, err := json.Marshal(imp)
	if err != nil {
		return Import{}, err
	}
	var out Import
	if err := json.Unmarshal(b, &out); err != nil {
		return Import{}, err
	}
	out.Outcome, out.ArchiveRemoved = imp.Outcome(), imp.ArchiveRemoved()
	folder, ok := FolderOf(imp.Archive.Key)
	if !ok {
		folder = archive.NPM
	}
	for i := range out.Attempts {
		rep := &out.Attempts[i].Report
		if rep.Ecosystem == nil || *rep.Ecosystem == "" {
			rep.Ecosystem = ptr(Ecosystem(folder))
		}
		if rep.Target.Python == nil {
			rep.Target.Python = ptr("")
		}
		if rep.Target.Glibc == nil {
			rep.Target.Glibc = ptr("")
		}
	}
	return out, nil
}

// sigOf is the signature an import recorded: the zero Object for a record of
// sealift 0.4, which signed nothing.
func sigOf(imp imports.Import) imports.Object {
	if imp.Signature == nil {
		return imports.Object{}
	}
	return *imp.Signature
}

type recordedObject struct {
	what string
	obj  imports.Object
}

// recorded lists an import's objects in the order they are checked and
// removed. A record of sealift 0.4 has no signature to list.
func recorded(imp imports.Import) []recordedObject {
	out := []recordedObject{{"the archive", imp.Archive}, {"the manifest", imp.Manifest}}
	if sig := sigOf(imp); sig.Key != "" {
		out = append(out, recordedObject{"the signature", sig})
	}
	return out
}

// stopping answers 503 for work the closed queue will not run, after ending
// its attempt so no record waits for a restart's sweep.
func (h *Handlers) stopping(user, id string) problem {
	if err := h.store.Abandon(user, id, "the service was stopping and did not run this attempt"); err != nil {
		h.log.Error("could not end an attempt that will not run", "user", user, "id", id, "error", cleanText(err.Error()))
	}
	return problem{status: 503, body: newProblem(503, "Service stopping", "the service is stopping and takes no new work")}
}

// RetryImport adds an attempt to one of the user's imports.
func (h *Handlers) RetryImport(ctx context.Context, req RetryImportRequestObject) (RetryImportResponseObject, error) {
	user := userFrom(ctx)
	fail := func(p problem) (RetryImportResponseObject, error) {
		return RetryImportdefaultApplicationProblemPlusJSONResponse{StatusCode: p.status, Body: p.body}, nil
	}
	refuse := func(detail, id string) (RetryImportResponseObject, error) {
		return RetryImport409ApplicationProblemPlusJSONResponse(ImportConflict{
			Type: ptr("about:blank"), Title: "Cannot retry this import", Status: 409, Detail: &detail, ImportId: &id,
		}), nil
	}
	h.startMu.Lock()
	defer h.startMu.Unlock()
	// The store checks the id's shape before it joins any path.
	imp, err := h.store.Get(user, req.ImportId)
	if errors.Is(err, imports.ErrNotFound) {
		return fail(problem{status: 404, body: newProblem(404, "Not found", "no such import")})
	}
	if err != nil {
		return nil, err
	}
	if h.objects == nil {
		return refuse("MinIO is not configured: the settings file has no minio section", imp.ID)
	}
	if imp.Attempts[len(imp.Attempts)-1].Status != imports.StatusEnded {
		return refuse("an attempt of this import is queued or running", imp.ID)
	}
	// Only the archive's presence is checked here; the attempt compares both ETags.
	hctx, cancel := context.WithTimeout(ctx, minioCallTimeout)
	defer cancel()
	switch _, err := h.objects.Head(hctx, bucketOf(user), imp.Archive.Key); {
	case errors.Is(err, s3.ErrNotFound):
		return refuse("the archive is no longer in MinIO", imp.ID)
	case err != nil:
		return fail(h.minioProblem("check that the archive is still there", err))
	}
	var files []string
	if req.Body != nil && req.Body.Packages != nil {
		files = *req.Body.Packages
	}
	id := imp.ID
	imp, err = h.store.Retry(user, id, files...)
	switch {
	case errors.Is(err, imports.ErrBusy):
		return refuse("an attempt of this import is queued or running", id)
	case errors.Is(err, imports.ErrRetryList):
		// The list comes from the client: neither the answer nor the log repeats it.
		h.log.Info("refused a retry", "user", user, "id", id, "check", "packages")
		return fail(problem{status: 400, body: newProblem(400, "Bad request", "the packages to retry must be failed packages of the latest attempt")})
	case err != nil:
		return nil, err
	}
	if !h.submit(user, imp.ID) {
		return fail(h.stopping(user, imp.ID))
	}
	out, err := h.answer(imp)
	if err != nil {
		return nil, err
	}
	return RetryImport202JSONResponse(out), nil
}

// CancelImport ends the latest attempt of one of the user's imports: a queued
// one at once, a running one before its next package.
func (h *Handlers) CancelImport(ctx context.Context, req CancelImportRequestObject) (CancelImportResponseObject, error) {
	user := userFrom(ctx)
	// logRefused names the kind of a refusal; an id of the wrong shape stays
	// out of the log, since it comes from the client unchecked.
	logRefused := func(check string) {
		args := []any{"user", user}
		if imports.ValidID(req.ImportId) {
			args = append(args, "id", req.ImportId)
		}
		h.log.Info("refused a cancel", append(args, "check", check)...)
	}
	refuse := func(detail, id string) (CancelImportResponseObject, error) {
		return CancelImport409ApplicationProblemPlusJSONResponse(ImportConflict{
			Type: ptr("about:blank"), Title: "Cannot cancel this import", Status: 409, Detail: &detail, ImportId: &id,
		}), nil
	}
	// A cancel waits for a start or a retry to queue its attempt, so it never
	// meets a record the queue has not been given yet.
	h.startMu.Lock()
	defer h.startMu.Unlock()
	// The store checks the id's shape before it joins any path.
	imp, err := h.store.Cancel(user, req.ImportId)
	switch {
	case errors.Is(err, imports.ErrNotFound):
		logRefused("not found")
		return CancelImportdefaultApplicationProblemPlusJSONResponse{StatusCode: 404, Body: newProblem(404, "Not found", "no such import")}, nil
	case errors.Is(err, imports.ErrEnded):
		logRefused("ended")
		return refuse("the latest attempt of this import has ended", req.ImportId)
	case errors.Is(err, imports.ErrBusy):
		logRefused("running")
		return refuse("the running attempt of this import cannot be stopped here", req.ImportId)
	case err != nil:
		return nil, err
	}
	h.log.Info("cancelled an import", "user", user, "id", imp.ID)
	out, err := h.answer(imp)
	if err != nil {
		return nil, err
	}
	return CancelImport202JSONResponse(out), nil
}

// stopped is the report of an attempt that ended before it read the archive.
func (h *Handlers) stopped(imp imports.Import, outcome, reason string) importer.Report {
	unchecked := false
	return importer.Report{
		Outcome: outcome, Reason: reason,
		Unencrypted: len(h.links) > 0, ImportVersion: h.importVersion,
		Archive: importer.ArchiveInfo{File: cleanText(path.Base(imp.Archive.Key))},
		// The trusted key's name, though no signature was checked.
		PublicKeySHA256: h.settings.PublicKeySHA256,
		Nexus:           importer.NexusInfo{URL: h.settings.NexusURL.String(), Repository: h.settings.Repository},
		Packages:        []importer.Result{},
		// No object was read, so no check ran.
		ArchiveChecked: &unchecked,
	}
}

// unchanged heads the archive, the manifest and the signature and compares their ETags with those recorded.
// It returns the report of an attempt that must not go on, or nil.
func (h *Handlers) unchanged(ctx context.Context, bucket string, imp imports.Import) *importer.Report {
	ctx, cancel := context.WithTimeout(ctx, minioCallTimeout)
	defer cancel()
	for _, o := range recorded(imp) {
		got, err := h.objects.Head(ctx, bucket, o.obj.Key)
		if err == nil && got.ETag == o.obj.ETag {
			continue
		}
		// A head that fails is a failure of MinIO, not of the archive.
		outcome, reason := importer.OutcomeIncomplete, ""
		var ref *archive.Refusal
		switch {
		case err == nil:
			err = changed(o.what)
		case errors.Is(err, s3.ErrNotFound):
			err = fmt.Errorf("%s is no longer in MinIO", o.what)
		}
		if errors.As(err, &ref) {
			outcome, reason = importer.OutcomeRefused, ref.Reason
		} else {
			reason = cleanText("could not check " + o.what + " in MinIO: " + err.Error())
		}
		rep := h.stopped(imp, outcome, reason)
		return &rep
	}
	return nil
}

// RunAttempt runs one attempt of imp: it checks the three objects against the
// recorded ETags, reads them from the user's bucket and imports them as
// `sealift import` does. A complete attempt then removes the archive, its
// manifest and its signature from MinIO, when all are unchanged; it returns that removal as a
// function for the queue to call once the end is stored. It keeps its files in a
// directory of its own below dir and removes it.
func (h *Handlers) RunAttempt(ctx context.Context, imp imports.Import, dir string, p importer.Progress) (importer.Report, imports.Remover) {
	bucket := bucketOf(imp.User)
	if rep := h.unchanged(ctx, bucket, imp); rep != nil {
		if ctx.Err() != nil && rep.Outcome == importer.OutcomeIncomplete {
			// The stop cut the check short, MinIO did not fail: the queue names the stop.
			rep.Reason = ""
		}
		return *rep, nil
	}
	work, err := os.MkdirTemp(dir, "run-")
	if err != nil {
		h.log.Error("could not make a working directory", "user", imp.User, "id", imp.ID, "error", cleanText(err.Error()))
		return h.stopped(imp, importer.OutcomeRefused, serviceReason+"no working directory"), nil
	}
	defer os.RemoveAll(work)
	// Every recorded key passed ArchiveKey, so it sits under one of the two folders.
	folder, _ := FolderOf(imp.Archive.Key)
	only, before := retried(imp)
	rep := importer.RunAttempt(ctx, importer.Attempt{
		Settings:       h.settings,
		Source:         minioSource(h.objects, bucket, imp),
		ExpectedSHA256: imp.ExpectedSHA256,
		ImportVersion:  h.importVersion,
		Dir:            work,
		Unencrypted:    len(h.links) > 0,
		Progress:       p,
		Ecosystem:      folder,
		Only:           only,
		Before:         before,
	}, h.newPublisher)
	if !everyPackageIn(rep) {
		return rep, nil
	}
	return rep, func(ctx context.Context) *imports.Removal { return h.remove(ctx, bucket, imp) }
}

// retried returns, for a latest attempt that retries one cause, the files it
// uploads and the results of the attempt before it by file; nil for any other.
func retried(imp imports.Import) (map[string]bool, map[string]importer.Result) {
	n := len(imp.Attempts)
	if n < 2 || len(imp.Attempts[n-1].Retry) == 0 {
		return nil, nil
	}
	only := make(map[string]bool, len(imp.Attempts[n-1].Retry))
	for _, f := range imp.Attempts[n-1].Retry {
		only[f] = true
	}
	before := make(map[string]importer.Result, len(imp.Attempts[n-2].Report.Packages))
	for _, r := range imp.Attempts[n-2].Report.Packages {
		before[r.File] = r
	}
	return only, before
}

// everyPackageIn reports whether the report is complete and each of its
// packages was published or found in Nexus with the shipped bytes. A report
// with a package unaccounted for never allows a removal.
func everyPackageIn(rep importer.Report) bool {
	if rep.Outcome != importer.OutcomeComplete || rep.Counts.Failed != 0 {
		return false
	}
	for _, r := range rep.Packages {
		if r.State != importer.Published && r.State != importer.Present {
			return false
		}
	}
	return true
}
