package service

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
	"github.com/MorganKryze/sealift/internal/store/imports"
)

var lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// noImport is the one answer of every report address that names no import:
// unknown, removed, unreadable, or with a user or an id that cannot be one.
func noImport() GetReportdefaultApplicationProblemPlusJSONResponse {
	return GetReportdefaultApplicationProblemPlusJSONResponse{StatusCode: 404, Body: newProblem(404, "Not found", "no import has this address")}
}

// GetReport reads the report of any user's import for any signed-in user.
// The address names the importer, since ids are unique within one user's
// folder only.
func (h *Handlers) GetReport(_ context.Context, req GetReportRequestObject) (GetReportResponseObject, error) {
	if !imports.ValidUser(req.User) || !imports.ValidID(req.ImportId) {
		return noImport(), nil
	}
	imp, err := h.store.Get(req.User, req.ImportId)
	if errors.Is(err, imports.ErrNotFound) {
		return noImport(), nil
	}
	if err != nil {
		// A record the store cannot read names no import this page can show.
		h.log.Warn("could not read an import", "user", req.User, "id", req.ImportId, "error", cleanText(err.Error()))
		return noImport(), nil
	}
	var signed *archive.Review
	if reviewStateOf(imp) == ReviewStateKept {
		signed, err = h.store.KeptReview(imp.User, imp.ID)
		if err != nil {
			h.log.Warn("could not read a kept review", "user", imp.User, "id", imp.ID, "error", cleanText(err.Error()))
			signed = nil
		}
	}
	return GetReport200JSONResponse(reportOf(imp, signed)), nil
}

// reportOf is the report screen's account of imp, with the review it keeps
// when signed is not nil.
func reportOf(imp imports.Import, signed *archive.Review) ImportReport {
	folder, file := archiveName(imp.Archive.Key)
	decided := deciding(imp)
	out := ImportReport{
		Id: imp.ID, Importer: imp.User, CreatedAt: imp.CreatedAt, Outcome: imp.Outcome(),
		Ecosystem: reportEcosystem(imp), Folder: folder, File: file,
		Packages: inNexus(imp), Missing: missingOf(imp), Crossing: crossingNamed(imp),
		Archive: archiveOf(imp, decided), Checks: checksOf(decided), Review: reviewOf(imp, signed),
	}
	if a := latest(imp, func(a imports.Attempt) bool { return a.EndedAt != nil }); a != nil {
		out.EndedAt = a.EndedAt
		if decided.Outcome == importer.OutcomeComplete && decided.EndedAt != nil {
			out.EndedAt = decided.EndedAt
		}
	}
	if a := latest(imp, func(a imports.Attempt) bool { return a.Report.Nexus.Repository != "" }); a != nil {
		out.Repository = &a.Report.Nexus.Repository
	}
	if v := sealedBy(imp); v != "" {
		out.SealedBy = &v
	}
	if v := decided.Report.ImportVersion; v != "" {
		out.ImportedBy = &v
	} else if a := latest(imp, func(a imports.Attempt) bool { return a.Report.ImportVersion != "" }); a != nil {
		out.ImportedBy = &a.Report.ImportVersion
	}
	return out
}

// latest is the newest attempt of imp that keep accepts, or nil.
func latest(imp imports.Import, keep func(imports.Attempt) bool) *imports.Attempt {
	for i := len(imp.Attempts) - 1; i >= 0; i-- {
		if keep(imp.Attempts[i]) {
			return &imp.Attempts[i]
		}
	}
	return nil
}

// deciding is the attempt whose checks and versions the report shows: the
// one that completed the import, else the latest that started, since one
// cancelled or interrupted in the queue ran no check, else the latest.
func deciding(imp imports.Import) imports.Attempt {
	if a := latest(imp, func(a imports.Attempt) bool { return a.Outcome == importer.OutcomeComplete }); a != nil {
		return *a
	}
	if a := latest(imp, func(a imports.Attempt) bool { return a.StartedAt != nil }); a != nil {
		return *a
	}
	if len(imp.Attempts) == 0 {
		return imports.Attempt{}
	}
	return imp.Attempts[len(imp.Attempts)-1]
}

// archiveName splits an archive's key into its folder below packages/npm/ or
// packages/pip/, with a trailing slash, and its file name.
func archiveName(key string) (folder, file string) {
	rel := key
	if eco, ok := FolderOf(key); ok {
		rel = strings.TrimPrefix(key, folderFor(eco))
	}
	cut := strings.LastIndex(rel, "/")
	return rel[:cut+1], rel[cut+1:]
}

// reportEcosystem is the ecosystem the latest report names, else the archive's
// folder's.
func reportEcosystem(imp imports.Import) Ecosystem {
	if a := latest(imp, func(a imports.Attempt) bool { return a.Report.Ecosystem != "" }); a != nil {
		return Ecosystem(a.Report.Ecosystem)
	}
	if eco, ok := FolderOf(imp.Archive.Key); ok {
		return Ecosystem(eco)
	}
	return Npm
}

// sealedBy is the sealift version that sealed the archive, as the latest
// attempt to read the manifest found it.
func sealedBy(imp imports.Import) string {
	if a := latest(imp, func(a imports.Attempt) bool { return a.Report.ToolVersion != "" }); a != nil {
		return a.Report.ToolVersion
	}
	return ""
}

// crossingNamed is the crossing the latest signed manifest names, without the
// review's figures, which the review's state decides.
func crossingNamed(imp imports.Import) *Crossing {
	a := latest(imp, func(a imports.Attempt) bool { return a.Report.Crossing != nil })
	if a == nil {
		return nil
	}
	c := a.Report.Crossing
	out := &Crossing{SealedAt: c.SealedAt, Packages: c.Packages}
	if c.Project != "" {
		out.Project = &c.Project
	}
	return out
}

// listing is the latest attempt that lists the manifest's packages.
func listing(imp imports.Import, ended bool) *imports.Attempt {
	return latest(imp, func(a imports.Attempt) bool {
		return len(a.Report.Packages) > 0 && (!ended || a.Status == imports.StatusEnded)
	})
}

// publishedFiles are the files any attempt of imp published.
func publishedFiles(imp imports.Import) map[string]bool {
	out := map[string]bool{}
	for _, a := range imp.Attempts {
		for _, p := range a.Report.Packages {
			if p.State == importer.Published {
				out[p.File] = true
			}
		}
	}
	return out
}

// unreached reports whether the attempt stopped before p ended: pending, or
// failed as interrupted, which a record of sealift 0.4.0 says in its reason.
func unreached(p importer.Result) bool {
	if p.State == importer.Pending {
		return true
	}
	if p.State != importer.Failed {
		return false
	}
	if p.Kind != "" {
		return p.Kind == importer.KindInterrupted
	}
	return p.Reason == "interrupted" || p.Reason == "not reached"
}

// isInNexus reports whether p, as attempt a lists it, is in Nexus: a found
// it there, or an earlier attempt published it and a stopped before p ended.
func isInNexus(p importer.Result, published map[string]bool) bool {
	return p.State == importer.Published || p.State == importer.Present || (published[p.File] && unreached(p))
}

// inNexus counts the packages in Nexus across the import's attempts.
func inNexus(imp imports.Import) PackagesInNexus {
	a := listing(imp, false)
	if a == nil {
		if c := latest(imp, func(a imports.Attempt) bool { return a.Report.Crossing != nil }); c != nil {
			return PackagesInNexus{Total: c.Report.Crossing.Packages}
		}
		return PackagesInNexus{}
	}
	published := publishedFiles(imp)
	out := PackagesInNexus{Total: len(a.Report.Packages)}
	for _, p := range a.Report.Packages {
		if isInNexus(p, published) {
			out.InNexus++
		}
	}
	return out
}

// missingOf lists the packages the latest ended attempt left out of Nexus,
// with their kind and none of their reason's text.
func missingOf(imp imports.Import) []MissingPackage {
	out := []MissingPackage{}
	a := listing(imp, true)
	if a == nil {
		return out
	}
	published := publishedFiles(imp)
	for _, p := range a.Report.Packages {
		if isInNexus(p, published) {
			continue
		}
		m := MissingPackage{Name: p.Name, Version: p.Version, File: p.File}
		switch {
		case unreached(p):
			m.Kind = ptr(MissingPackageKindInterrupted)
		case p.Kind != "":
			m.Kind = ptr(MissingPackageKind(p.Kind))
		}
		if p.Kind == importer.KindNexus && p.NexusStatus >= 100 && p.NexusStatus <= 599 {
			m.NexusStatus = ptr(p.NexusStatus)
		}
		out = append(out, m)
	}
	return out
}

// archiveOf is the archive's size and sha256 as the latest manifest read
// declares them, and the sha256 the deciding attempt measured.
func archiveOf(imp imports.Import, decided imports.Attempt) ReportedArchive {
	var out ReportedArchive
	if a := latest(imp, func(a imports.Attempt) bool { return lowerHex64.MatchString(a.Report.Archive.SHA256) }); a != nil {
		out.Sha256, out.Size = &a.Report.Archive.SHA256, &a.Report.Archive.Size
	}
	if s := decided.Report.ReceivedSHA256; lowerHex64.MatchString(s) {
		out.ReceivedSha256 = &s
	}
	return out
}

// signatureReasons begin the reasons the signature check refuses with.
var signatureReasons = []string{
	"the archive is unsigned: ",
	archive.SignatureFile + " is not a signature this import reads: ",
	"the manifest is signed by another key",
	"the signature does not match the manifest",
}

// uncheckedRefusal is what the report, which every signed-in user reads,
// says of a refusal no check made: its reason can carry a local path, an
// error from MinIO or the settings, which only the importer's page shows.
const uncheckedRefusal = "The archive could not be checked."

// wrongFolderReason begins the reason of the one refusal an attempt makes
// between the signature that verified and the manifest it parses.
const wrongFolderReason = "the manifest describes "

// signatureRefused reports whether a refusal's reason is the signature
// check's.
func signatureRefused(reason string) bool {
	for _, p := range signatureReasons {
		if strings.HasPrefix(reason, p) {
			return true
		}
	}
	return false
}

// archiveReadReason begins the archive check's refusal on a read error,
// which it follows with the error's text.
const archiveReadReason = "could not read the archive: "

// The archive check's reasons (archive/verify.go) begin as archiveStarts do,
// or name a file first and end as archiveEnds do.
var (
	archiveStarts = []string{
		archiveReadReason,
		"archive size is ",
		"archive sha256 ",
		"the archive is not a gzip-compressed tar",
		"the archive holds more than ",
		"an entry name is longer than ",
		"entry ",
	}
	archiveEnds = []string{
		" is not listed in the manifest",
		" is absent from the archive",
		" does not match its shipped sha512",
		" does not match its original integrity",
		" does not match its sha256",
		": shippedSha512 is not hex",
		": originalIntegrity is not usable",
		": sha256 is not hex",
	}
)

// archiveRefused reports whether the archive check refused rep's attempt:
// it measured the file it received, or the reason is one of its own. The
// sha256 decides when a long file name cut the reason short; sealift 0.8.0
// recorded none.
func archiveRefused(rep importer.Report) bool {
	if lowerHex64.MatchString(rep.ReceivedSHA256) {
		return true
	}
	for _, p := range archiveStarts {
		if strings.HasPrefix(rep.Reason, p) {
			return true
		}
	}
	for _, s := range archiveEnds {
		if strings.HasSuffix(rep.Reason, s) {
			return true
		}
	}
	return false
}

// checksOf is what attempt a says of its three checks. An attempt that ran
// and does not say whether its archive passed was recorded by sealift 0.4.0
// or earlier, and none of its checks reads as passed. One that ended before
// it ran, cancelled or interrupted in the queue, names no import version. A
// refusal fails a check only when that check made it. Other refusals come
// from MinIO, such as an object that changed, from the steps between the
// checks, such as a manifest that does not parse or settings with no pip
// repository, or from the service, such as a full disk.
func checksOf(a imports.Attempt) ReportChecks {
	rep := a.Report
	var out ReportChecks
	if lowerHex64.MatchString(rep.PublicKeySHA256) {
		out.PublicKeySha256 = &rep.PublicKeySHA256
	}
	refused := a.Status == imports.StatusEnded && a.Outcome == importer.OutcomeRefused
	if a.Status == imports.StatusEnded && rep.ArchiveChecked == nil && rep.ImportVersion != "" {
		out.Signature, out.Archive, out.Packages = CheckStateNotRecorded, CheckStateNotRecorded, CheckStateNotRecorded
		return out
	}
	checked := rep.ArchiveChecked != nil && *rep.ArchiveChecked
	// An attempt parses the manifest only once its signature verified.
	parsed := checked || rep.Crossing != nil
	out.Signature, out.Archive, out.Packages = CheckStateNotChecked, CheckStateNotChecked, CheckStateNotChecked
	switch {
	case parsed, refused && strings.HasPrefix(rep.Reason, wrongFolderReason):
		out.Signature = CheckStatePassed
	case refused && signatureRefused(rep.Reason):
		out.Signature = CheckStateFailed
	}
	switch {
	case checked:
		out.Archive = CheckStatePassed
	case refused && parsed && archiveRefused(rep):
		out.Archive = CheckStateFailed
	}
	if refused && rep.Reason != "" {
		out.Refusal = refusalShown(rep.Reason, out)
	}
	for _, p := range rep.Packages {
		if p.State == importer.Failed && p.Kind == importer.KindMismatch {
			out.Packages = CheckStateFailed
		}
	}
	if out.Packages != CheckStateFailed && checked && a.Outcome == importer.OutcomeComplete {
		out.Packages = CheckStatePassed
	}
	return out
}

// refusalShown is the refusal's reason when the signature check, the folder
// check or the archive check made it, and uncheckedRefusal otherwise. The
// archive check's read errors carry the reader's error, so they read as
// unchecked too.
func refusalShown(reason string, checks ReportChecks) *string {
	own := checks.Signature == CheckStateFailed ||
		checks.Signature == CheckStatePassed && strings.HasPrefix(reason, wrongFolderReason) ||
		checks.Archive == CheckStateFailed && !strings.HasPrefix(reason, archiveReadReason)
	if own {
		return &reason
	}
	return ptr(uncheckedRefusal)
}

// reviewStateOf chooses what the report says of the signed review, from the
// record and the versions that wrote it.
func reviewStateOf(imp imports.Import) ReviewState {
	outcome := imp.Outcome()
	if outcome == importer.OutcomeRefused {
		return ReviewStateNotRead
	}
	if k := imp.Kept; k != nil {
		switch {
		case k.Review:
			return ReviewStateKept
		case k.Problem != "":
			return ReviewStateKeptOut
		default:
			return ReviewStateNotCarried
		}
	}
	if figuresOf(imp) != nil {
		return ReviewStateFigures
	}
	waiting := outcome == string(imports.StatusQueued) || outcome == string(imports.StatusRunning)
	if waiting && latest(imp, func(a imports.Attempt) bool { return a.Report.Crossing != nil }) == nil {
		return ReviewStateWaiting
	}
	if releaseBefore(sealedBy(imp), 0, 8, 0) {
		return ReviewStateNotCarried
	}
	return ReviewStateNotRecorded
}

// figuresOf is the review's figures the latest signed manifest carries.
func figuresOf(imp imports.Import) *CrossingReview {
	a := latest(imp, func(a imports.Attempt) bool { return a.Report.Crossing != nil })
	if a == nil || a.Report.Crossing.Review == nil {
		return nil
	}
	r := a.Report.Crossing.Review
	out := &CrossingReview{Updated: r.Updated, CvesBefore: r.CVEsBefore[:], Carried: r.Carried, Jumps: r.Jumps}
	if r.CVEsAfter != nil {
		after := r.CVEsAfter[:]
		out.CvesAfter = &after
	}
	return out
}

// reviewOf is the report's account of the signed review. A review the
// record names but the store cannot read shows as the figures alone.
func reviewOf(imp imports.Import, signed *archive.Review) ReportReview {
	state := reviewStateOf(imp)
	if state == ReviewStateKept && signed == nil {
		state = ReviewStateNotRecorded
		if figuresOf(imp) != nil {
			state = ReviewStateFigures
		}
	}
	out := ReportReview{State: state}
	switch state {
	case ReviewStateKept:
		out.Figures, out.Signed = figuresOf(imp), signedOf(signed)
		if signed.CVEDatabase != "" {
			out.CveDatabase = &signed.CVEDatabase
		}
	case ReviewStateFigures:
		out.Figures = figuresOf(imp)
	case ReviewStateKeptOut:
		out.Problem = &imp.Kept.Problem
	}
	return out
}

// signedOf is the contract's shape of the review's lists, none of them null.
// An add's packages and peer conflicts, and the dependencies left out, stay
// absent from a review without them, an update's among them.
func signedOf(r *archive.Review) *SignedReview {
	var out SignedReview
	// The review's lists and the contract share their field names.
	b, err := json.Marshal(r)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return nil
	}
	if out.Updates == nil {
		out.Updates = []ReviewUpdate{}
	}
	if out.Kept == nil {
		out.Kept = []ReviewKept{}
	}
	if out.Jumps == nil {
		out.Jumps = []ReviewJump{}
	}
	if out.Left == nil {
		out.Left = []ReviewCVE{}
	}
	if out.Yanked == nil {
		out.Yanked = []ReviewYanked{}
	}
	if out.Signals != nil {
		for i := range *out.Signals {
			if s := &(*out.Signals)[i]; s.Signals == nil {
				s.Signals = []SignedSignal{}
			}
		}
	}
	return &out
}

// releaseBefore reports whether version names a release, X.Y.Z with an
// optional leading v, earlier than major.minor.patch. Anything else, a dev
// build or a pre-release, is no release.
func releaseBefore(version string, major, minor, patch int) bool {
	parts := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if len(parts) != 3 {
		return false
	}
	var got [3]int
	for i, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return false
		}
		got[i] = n
	}
	for i, want := range []int{major, minor, patch} {
		if got[i] != want {
			return got[i] < want
		}
	}
	return false
}
