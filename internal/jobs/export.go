package jobs

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/report"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/rank"
	"github.com/MorganKryze/sealift/sbom"
)

// ToolVersion is sealift's own version, reported in manifest.json and
// summary.md. The Dockerfile overwrites it at build time with -ldflags,
// from the release workflow's own VERSION build arg; a local build keeps
// this zero value.
var ToolVersion = "dev"

// ErrUnknownSelection reports a selection entry naming a version the
// analysis never resolved: neither a dependency's current version nor one
// of its candidates.
var ErrUnknownSelection = errors.New("jobs: selection names a version the analysis did not resolve")

// ErrTampered reports a downloaded tarball whose bytes do not match the
// integrity recorded in the analysis lockfile: the mirror or the network
// path between it and sealift may have altered the file.
var ErrTampered = errors.New("jobs: downloaded tarball does not match its recorded integrity, possible tampering")

// AnalysisRef points an export at the analysis it exports from.
type AnalysisRef struct {
	ID     string
	Dir    string // the committed analyses/<id> directory
	Result Result
}

// Export builds the package list from an analysis' selection, downloads
// and re-packs each tarball, writes the reproducible archive, and writes
// the reports beside it.
type Export struct {
	Store    *store.Store
	Registry *npm.Client
	Trivy    runner.Trivy
	Project  store.Project
	Settings store.Settings
	Analysis AnalysisRef
	Request  ExportRequest
	Review   policy.Review // the review rules the request was checked against
	// OSV is asked once more about every package the export ships; nil
	// refuses the export.
	OSV *osv.Client
	Dir string
	ID  string

	beforeStrip, beforeArchive func() // a test's hooks after the download and strip steps
}

// ExportRequest is the input to an export: the versions selected per
// dependency and whether to include the current project tree. A dependency
// can select any subset of its current version and its candidates, not
// just one: other versions ship too, so one already sits in Nexus if the
// recommended one breaks the build on the air-gapped side.
// An empty or absent list for a dependency is the same as not selecting it.
type ExportRequest struct {
	Selection      map[string][]string `json:"selection"`      // dependency name to selected versions
	IncludeProject bool                `json:"includeProject"` // add the current project tree
	Reasons        []Reason            `json:"reasons"`
	// ProjectFindings is the analysis's scan of the project's lockfile,
	// read when the project tree ships: its packages ship too.
	ProjectFindings []rank.Finding `json:"-"`
	// ProjectHolders maps each "name@version" of the project's lockfile to
	// the direct dependencies whose tree holds it.
	ProjectHolders map[string][]string `json:"-"`
	// Shipped holds each "name@version" the archive would carry: the
	// selected versions' lockfiles, and the project's when it ships, kept
	// to the packages the target's platform installs.
	Shipped map[string]bool `json:"-"`
}

// Kind identifies this job to the queue and in its events.
func (e *Export) Kind() string { return "export" }

// StoreID names the job by its store directory id, which the client uses.
func (e *Export) StoreID() string { return e.ID }

// ProjectID is the id of the project the job runs for.
func (e *Export) ProjectID() string { return e.Project.ID }

// exportStatusFile is the on-disk shape of a failed or cancelled export's
// status.json: enough for store.readExportInfo to report the same state,
// analysis id and first-failed-step cause a reader gets for an analysis.
// A successful export writes no status.json: manifest.json already carries
// its analysis id and creation time, and its state is Done by construction
// (only a complete export keeps a non-empty directory).
type exportStatusFile struct {
	State      store.State  `json:"state"`
	AnalysisID string       `json:"analysisId"`
	Steps      []stepRecord `json:"steps"`
	// Selection is what the export was asked for, so sealing again after a
	// failure or a cancel can send it whole.
	Selection map[string][]string `json:"selection"`
}

// Run executes the export's steps, emitting a "step" event around each one
// and "progress" events during the download step. A successful Run leaves
// e.Dir ready for the caller to commit (rename it into place), since Export
// does not know the final path store.Pending renames to.
//
// On failure or cancellation, Run removes only its own working files
// (downloads/, stripped/, the Trivy scan input and any partial archive)
// and writes status.json instead of removing e.Dir outright: a failed
// export keeping nothing on disk is what made its cause unreadable even
// while it was still live, since the next poll found no export at all.
func (e *Export) Run(ctx context.Context, emit func(Event)) (err error) {
	var steps []stepRecord
	// Every step event passes here, so each failed step's cause is
	// cleaned of the data root once, whichever step failed.
	record := func(ev Event) {
		if ev.Kind == "step" {
			var d stepData
			if json.Unmarshal(ev.Data, &d) == nil {
				if d.Error != "" {
					d.Error = causeText(e.Store.Root(), d.Error)
					ev.Data = mustJSON(d)
				}
				steps = append(steps, stepRecord{Name: d.Name, State: string(d.State), DurationMs: d.DurationMs, Error: d.Error})
			}
		}
		emit(ev)
	}
	defer func() {
		if err != nil {
			e.failed(ctx, steps)
		}
	}()

	// One key signs the whole export: a regenerate while it runs must not
	// split the archive's manifest and the signature across two keys.
	key := e.Store.SigningKey()
	// A key that does not read would fail the signature at the end, after
	// every download; fail before the first one instead, as a failed
	// step so the screen shows the cause.
	if err := key.Err(); err != nil {
		emitFailedStep(record, "prepare", 0, err)
		return err
	}

	if err := stillMissingOnNPM(ctx, e.Registry, e.Analysis.Result.Without); err != nil {
		emitFailedStep(record, "package-list", 0, err)
		return err
	}
	pkgs, err := e.packageList(ctx, record)
	if err != nil {
		return err
	}
	downloaded, err := e.downloadAll(ctx, record, pkgs)
	if err != nil {
		return err
	}
	if e.beforeStrip != nil {
		e.beforeStrip()
	}
	shipped, err := e.stripAll(ctx, record, downloaded)
	if err != nil {
		return err
	}
	if e.beforeArchive != nil {
		e.beforeArchive()
	}
	arch, err := e.writeArchive(ctx, record, shipped)
	if err != nil {
		return err
	}
	if err := e.writeReports(ctx, record, shipped, arch, key); err != nil {
		return err
	}
	if err := e.pruneWorkingFiles(); err != nil {
		return err
	}
	return nil
}

// failed cleans up a failed or cancelled run's working files and writes
// status.json, leaving e.Dir non-empty so Service's finalizer commits it
// instead of discarding it. It never returns an error: a failure to record
// a failure must not itself fail louder than the failure being recorded,
// and finalizePending already treats a directory this leaves empty (every
// removal failed) as one to discard.
func (e *Export) failed(ctx context.Context, steps []stepRecord) {
	// Every deliverable goes, not only the archive: a failed export offers
	// no file for download, whatever step it failed at.
	for _, name := range []string{
		"downloads", "stripped", "export.cdx-input.json", "packages_npm.tar.gz",
		"manifest.json", archive.SignatureFile, "report.trivy.json", "report.cdx.json", "findings.csv", "summary.md",
	} {
		if rerr := os.RemoveAll(filepath.Join(e.Dir, name)); rerr != nil {
			slog.Warn("jobs: export cleanup after failure", "path", name, "error", rerr)
		}
	}
	state := store.Failed
	if ctx.Err() != nil {
		state = store.Cancelled
	}
	status := exportStatusFile{State: state, AnalysisID: e.Analysis.ID, Steps: steps, Selection: recordedSelection(e.Request.Selection)}
	if werr := e.Store.WriteJSON(filepath.Join(e.Dir, "status.json"), status); werr != nil {
		slog.Warn("jobs: write export status.json after failure", "error", werr)
	}
}

// pruneWorkingFiles removes everything writeArchive and writeReports only
// needed as an intermediate: downloads/ is empty by now (downloadOne moves
// every tarball into the shared cache as it goes), stripped/ holds a
// second copy of every rewritten tarball that writeArchive already read
// into the committed archive, and export.cdx-input.json is Trivy's scan
// input, not one of the export's own files. Left behind, the two
// directories double the export's size on disk, and the stray JSON leaks
// into ExportInfo.Files through the API.
func (e *Export) pruneWorkingFiles() error {
	for _, name := range []string{"downloads", "stripped", "export.cdx-input.json"} {
		if err := os.RemoveAll(filepath.Join(e.Dir, name)); err != nil {
			return fmt.Errorf("jobs: remove %s: %w", name, err)
		}
	}
	return nil
}

// packageList is step 1: the union of the lockfiles of every selected
// version of every dependency, plus the project lockfile when the flag is
// on, platform filtered and deduped by name and version.
func (e *Export) packageList(ctx context.Context, emit func(Event)) ([]npm.LockPackage, error) {
	start := time.Now()
	emitStep(emit, "package-list", store.Running, 0)

	if bad := ValidateSelection(e.Analysis.Result, e.Request.Selection); len(bad) > 0 {
		err := fmt.Errorf("%w: %s", ErrUnknownSelection, strings.Join(bad, ", "))
		emitFailedStep(emit, "package-list", time.Since(start), err)
		return nil, err
	}

	platform := npm.Platform{OS: e.Project.Target.OS, CPU: e.Project.Target.CPU, Libc: e.Project.Target.Libc}
	byKey := map[string]npm.LockPackage{}

	add := func(pkgs []npm.LockPackage) {
		for _, p := range platform.Filter(pkgs) {
			if _, ok := byKey[p.Key()]; !ok {
				byKey[p.Key()] = p
			}
		}
	}

	for _, name := range sortedKeys(e.Request.Selection) {
		for _, version := range e.Request.Selection[name] {
			lock, err := e.readLockfile(e.candidateLockfilePath(name, version))
			if err != nil {
				emitFailedStep(emit, "package-list", time.Since(start), err)
				return nil, err
			}
			add(lock)
		}
	}
	if e.Analysis.Result.Add != nil {
		// Each probe is closed, so an add ships its taken probes alone;
		// findings.csv still compares with the combined resolve, so an
		// analysis without one stops here, before any download.
		if _, err := e.combinedLockfile(); err != nil {
			emitFailedStep(emit, "package-list", time.Since(start), err)
			return nil, err
		}
	}
	// The versions the project's tree ships: a new analysis keeps them.
	projectKeys := map[string]bool{}
	if e.Request.IncludeProject {
		lock, err := e.readLockfile(filepath.Join(e.Analysis.Dir, "project", "pnpm-lock.yaml"))
		if err != nil {
			emitFailedStep(emit, "package-list", time.Since(start), err)
			return nil, err
		}
		add(lock)
		for _, p := range lock {
			projectKeys[p.Key()] = true
		}
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pkgs := make([]npm.LockPackage, len(keys))
	asked := make([]osv.Package, len(keys))
	// The review signs the signals of what this list ships, whatever
	// the request carried.
	e.Request.Shipped = make(map[string]bool, len(keys))
	for i, k := range keys {
		pkgs[i] = byKey[k]
		asked[i] = osv.Package{Ecosystem: "npm", Name: pkgs[i].Name, Version: pkgs[i].Version}
		e.Request.Shipped[k] = true
	}
	if err := recheckMalicious(ctx, e.OSV, asked, func(p osv.Package) bool { return projectKeys[p.Name+"@"+p.Version] }, func(kept []string) string {
		return ", and the project's own tree holds " + andList(kept) + ": replace package.json and analyse again"
	}, e.Settings.ResolveParallelism); err != nil {
		emitFailedStep(emit, "package-list", time.Since(start), err)
		return nil, err
	}
	emitStep(emit, "package-list", store.Done, time.Since(start))
	return pkgs, nil
}

// validSelections returns the "name@version" pairs an export may select
// from: each dependency's current version, plus every candidate the
// analysis ranked. The current version is resolved and scanned the same
// way a candidate is, so its lockfile lives at the same path.
func validSelections(r Result) map[string]bool {
	valid := map[string]bool{}
	for _, d := range r.Dependencies {
		valid[d.Name+"@"+d.Current] = true
		for _, c := range d.Candidates {
			valid[d.Name+"@"+c.Version] = true
		}
	}
	return valid
}

// ValidateSelection returns every "name@version" pair of sel that names a
// version the analysis did not resolve: neither a dependency's current
// version nor one of its candidates. It checks every version of every
// dependency and reports every offending pair, not just the first, so a
// caller (the API handler that queues an export, or packageList itself)
// can answer with all of them at once instead of making the client retry
// one field at a time.
func ValidateSelection(result Result, sel map[string][]string) []string {
	valid := validSelections(result)
	var bad []string
	for _, name := range sortedKeys(sel) {
		for _, version := range sel[name] {
			if !valid[name+"@"+version] {
				bad = append(bad, name+"@"+version)
			}
		}
	}
	return bad
}

func (e *Export) candidateLockfilePath(name, version string) string {
	return filepath.Join(e.Analysis.Dir, "candidates", name+"@"+version, "pnpm-lock.yaml")
}

func (e *Export) readLockfile(path string) ([]npm.LockPackage, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("jobs: read %s: %w", path, err)
	}
	defer f.Close()
	pkgs, err := npm.ParseLockfile(f)
	if err != nil {
		return nil, fmt.Errorf("jobs: %s: %w", path, err)
	}
	return pkgs, nil
}

// downloadedPackage is a tarball step 2 fetched into the tarball cache.
type downloadedPackage struct {
	npm.LockPackage
	CachePath string
	SHA512    string
}

// downloadAll is step 2: e.Settings.DownloadParallelism downloads at a
// time, https://registry.npmjs.org/<name>/-/<basename>-<version>.tgz,
// checked against the lockfile integrity and stored in the tarball cache
// keyed by sha512. npm.Client.DownloadFile already retries three times
// with backoff on network errors and never retries an integrity mismatch;
// that mismatch fails the export at once, with a possible-tampering
// message, and cancels the other downloads still in flight.
func (e *Export) downloadAll(ctx context.Context, emit func(Event), pkgs []npm.LockPackage) ([]downloadedPackage, error) {
	start := time.Now()
	emitStep(emit, "download", store.Running, 0)

	if err := os.MkdirAll(filepath.Join(e.Dir, "downloads"), 0o770); err != nil {
		werr := fmt.Errorf("jobs: create downloads dir: %w", err)
		emitFailedStep(emit, "download", time.Since(start), werr)
		return nil, werr
	}
	if err := os.MkdirAll(filepath.Join(e.Store.Root(), "cache", "tarballs"), 0o770); err != nil {
		werr := fmt.Errorf("jobs: create tarball cache: %w", err)
		emitFailedStep(emit, "download", time.Since(start), werr)
		return nil, werr
	}

	n := e.Settings.DownloadParallelism
	if n <= 0 {
		n = 16
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, n)
	results := make([]downloadedPackage, len(pkgs))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	var done int32
	var cacheHits int32

	for i, p := range pkgs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p npm.LockPackage) {
			defer wg.Done()
			defer func() { <-sem }()
			d, hit, err := e.downloadOne(dctx, p)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				cancel()
				return
			}
			results[i] = d
			if hit {
				atomic.AddInt32(&cacheHits, 1)
			}
			emit(progressEvent(int(atomic.AddInt32(&done, 1)), len(pkgs), int(atomic.LoadInt32(&cacheHits))))
		}(i, p)
	}
	wg.Wait()

	if firstErr != nil {
		emitFailedStep(emit, "download", time.Since(start), firstErr)
		return nil, firstErr
	}
	emitStep(emit, "download", store.Done, time.Since(start))
	return results, nil
}

// downloadOne fetches one package into the tarball cache, reporting
// whether it was already there: hit is true only for the sha512 shortcut
// below, never for a package that still made a network request even if
// its bytes happened to already exist under another name.
func (e *Export) downloadOne(ctx context.Context, p npm.LockPackage) (pkg downloadedPackage, hit bool, err error) {
	// The lockfile is untrusted and its name and version end up in a path.
	file, err := npm.PackFileName(p.Name, p.Version)
	if err != nil {
		return downloadedPackage{}, false, fmt.Errorf("jobs: %w", err)
	}
	// A collision rename keeps the first byte and the length, so this
	// refuses before any download what the strip step would refuse after.
	if !archive.ValidPackageFile(file) {
		return downloadedPackage{}, false, fmt.Errorf("jobs: %s@%s would ship as %s, a file name the import refuses", p.Name, p.Version, file)
	}
	if key, ok := sha512CacheKey(p.Integrity); ok {
		cachePath := filepath.Join(e.Store.Root(), "cache", "tarballs", key+".tgz")
		// The name claims the content: a file left wrong by an earlier run
		// would otherwise ship. A mismatch drops it and downloads again.
		if sum, err := fileSHA512(cachePath); err == nil && sum == key {
			return downloadedPackage{LockPackage: p, CachePath: cachePath, SHA512: key}, true, nil
		} else if err == nil {
			if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
				return downloadedPackage{}, false, fmt.Errorf("jobs: drop corrupt cache entry for %s@%s: %w", p.Name, p.Version, err)
			}
		}
	}

	// PackFileName folds a scope into the name, so @a/b and a-b would
	// share a file; escaping the name keeps each download apart.
	tmpPath := filepath.Join(e.Dir, "downloads", url.PathEscape(p.Name)+"@"+p.Version+".tgz")
	sha512Hex, err := e.Registry.DownloadFile(ctx, p.Name, p.Version, p.Integrity, tmpPath)
	if err != nil {
		if errors.Is(err, npm.ErrIntegrity) {
			return downloadedPackage{}, false, fmt.Errorf("%w: %s@%s: %w", ErrTampered, p.Name, p.Version, err)
		}
		return downloadedPackage{}, false, fmt.Errorf("jobs: download %s@%s: %w", p.Name, p.Version, err)
	}
	cachePath := filepath.Join(e.Store.Root(), "cache", "tarballs", sha512Hex+".tgz")
	if err := moveFile(tmpPath, cachePath); err != nil {
		return downloadedPackage{}, false, fmt.Errorf("jobs: cache %s@%s: %w", p.Name, p.Version, err)
	}
	return downloadedPackage{LockPackage: p, CachePath: cachePath, SHA512: sha512Hex}, false, nil
}

// fileSHA512 returns the hex sha512 of the regular file at path.
func fileSHA512(path string) (string, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sha512CacheKey returns the tarball cache's hex key when integrity is
// itself a sha512 SRI hash: that value already is the sha512 digest,
// base64 encoded, so decoding it costs nothing and lets downloadOne check
// the cache before making any network request. A sha1-only integrity
// (legacy packages) has no such shortcut: the sha512 digest is known only
// after downloading and hashing the bytes, so those packages always
// download, cache hit or not. That is an inherent limit of a cache keyed
// by a hash the lockfile does not always carry, not a bug to work around.
func sha512CacheKey(integrity string) (string, bool) {
	fields := strings.Fields(integrity)
	if len(fields) == 0 {
		return "", false
	}
	algo, encoded, ok := strings.Cut(fields[0], "-")
	if !ok || algo != "sha512" {
		return "", false
	}
	sum, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(sum), true
}

// shippedPackage is one tarball as it goes into the archive: the original
// package plus the file it ships from and whether that file lost its
// publishConfig.
type shippedPackage struct {
	npm.LockPackage
	File           string
	Path           string
	Size           int64
	SHA512         string // of the shipped bytes, equal to the original hash when not stripped
	OriginalSHA512 string
	Stripped       bool
}

// stripAll is step 3: package.json entries holding publishConfig get it
// removed and the tarball rewritten; every other tarball ships unchanged.
// It threads ctx through to stripOne, so a cancel between the end of the
// downloads and the end of the archive stops the export instead of
// stripping every remaining tarball first.
func (e *Export) stripAll(ctx context.Context, emit func(Event), downloaded []downloadedPackage) ([]shippedPackage, error) {
	start := time.Now()
	emitStep(emit, "strip", store.Running, 0)

	locked := make([]npm.LockPackage, len(downloaded))
	for i, d := range downloaded {
		locked[i] = d.LockPackage
	}
	files, err := exportFileNames(locked)
	if err != nil {
		emitFailedStep(emit, "strip", time.Since(start), err)
		return nil, err
	}

	strippedDir := filepath.Join(e.Dir, "stripped")
	shipped := make([]shippedPackage, len(downloaded))
	for i, d := range downloaded {
		s, err := e.stripOne(ctx, strippedDir, d, files[i])
		if err != nil {
			emitFailedStep(emit, "strip", time.Since(start), err)
			return nil, err
		}
		shipped[i] = s
	}
	emitStep(emit, "strip", store.Done, time.Since(start))
	return shipped, nil
}

// exportFileNames gives each package its file name under out/, in the
// order of pkgs. Each keeps the name npm pack gives it, so an export with
// no collision keeps its archive bytes. npm pack names @a/b and a-b alike:
// when packages of one export share a name, each scoped one among them
// takes a~b-1.0.0.tgz instead, whatever the order of pkgs. A pair that
// still shares a name after that, such as a legacy name holding ~ or two
// names that split name and version at another hyphen, fails the export
// naming both packages; no archive ships with a wrong file. A file name
// the import would refuse fails the export the same way, naming its
// package.
func exportFileNames(pkgs []npm.LockPackage) ([]string, error) {
	files := make([]string, len(pkgs))
	taken := map[string]int{}
	for i, p := range pkgs {
		file, err := npm.PackFileName(p.Name, p.Version)
		if err != nil {
			return nil, fmt.Errorf("jobs: %w", err)
		}
		files[i] = file
		taken[file]++
	}
	for i, p := range pkgs {
		if taken[files[i]] > 1 && strings.HasPrefix(p.Name, "@") {
			files[i] = strings.Replace(p.Name[1:], "/", "~", 1) + "-" + p.Version + ".tgz"
		}
	}
	owner := map[string]string{}
	for i, p := range pkgs {
		key := p.Name + "@" + p.Version
		// npm accepts a name or scope starting with - or ~; the import
		// would refuse the whole archive for its file.
		if !archive.ValidPackageFile(files[i]) {
			return nil, fmt.Errorf("jobs: %s would ship as %s, a file name the import refuses", key, files[i])
		}
		if other, ok := owner[files[i]]; ok {
			return nil, fmt.Errorf("jobs: %s and %s both take the file name %s", other, key, files[i])
		}
		owner[files[i]] = key
	}
	return files, nil
}

// stripOne ships d under file, the name exportFileNames gave it.
func (e *Export) stripOne(ctx context.Context, strippedDir string, d downloadedPackage, file string) (shippedPackage, error) {
	if err := ctx.Err(); err != nil {
		return shippedPackage{}, err
	}

	f, st, err := openRegular(d.CachePath, file)
	if err != nil {
		return shippedPackage{}, fmt.Errorf("jobs: %s@%s: %w", d.Name, d.Version, err)
	}
	defer f.Close()

	info, err := npm.InspectTarball(f)
	if err != nil {
		return shippedPackage{}, fmt.Errorf("jobs: inspect %s@%s: %w", d.Name, d.Version, err)
	}
	if !info.HasPublishConfig {
		// The archive step reads it again and checks its sha512.
		return shippedPackage{
			LockPackage: d.LockPackage, File: file, Path: d.CachePath, Size: st.Size(),
			SHA512: d.SHA512, OriginalSHA512: d.SHA512,
		}, nil
	}

	if err := os.MkdirAll(strippedDir, 0o770); err != nil {
		return shippedPackage{}, fmt.Errorf("jobs: create %s: %w", strippedDir, err)
	}
	outPath := filepath.Join(strippedDir, file)
	out, err := createNew(outPath)
	if err != nil {
		return shippedPackage{}, fmt.Errorf("jobs: create %s: %w", outPath, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		out.Close()
		return shippedPackage{}, fmt.Errorf("jobs: rewind %s: %w", d.CachePath, err)
	}
	sum := sha512.New()
	// The stripped bytes come from this read, so it carries the download's
	// sha512 check. StripPublishConfig reads the tarball to its end.
	in := newRehashed(f, recorded{name: file, size: st.Size(), sha512: d.SHA512})
	stripErr := npm.StripPublishConfig(io.MultiWriter(out, sum), in)
	if closeErr := out.Close(); stripErr == nil {
		stripErr = closeErr
	}
	if stripErr != nil {
		return shippedPackage{}, fmt.Errorf("jobs: strip publishConfig from %s@%s: %w", d.Name, d.Version, stripErr)
	}
	outSt, err := os.Stat(outPath)
	if err != nil {
		return shippedPackage{}, fmt.Errorf("jobs: stat %s: %w", outPath, err)
	}
	return shippedPackage{
		LockPackage: d.LockPackage, File: file, Path: outPath, Size: outSt.Size(),
		SHA512: hex.EncodeToString(sum.Sum(nil)), OriginalSHA512: d.SHA512, Stripped: true,
	}, nil
}

// writeArchive builds packages_npm.tar.gz from the package tarballs alone.
// The same selection always gives the same archive bytes, whatever key signs
// the manifest.
// archive.WriteTarGz calls each Entry's Open exactly once, in order, so
// checking ctx there is how this checks it between entries: WriteTarGz
// itself takes no context.
func (e *Export) writeArchive(ctx context.Context, emit func(Event), shipped []shippedPackage) (report.ArchiveManifest, error) {
	start := time.Now()
	emitStep(emit, "archive", store.Running, 0)

	entries := make([]archive.Entry, 0, len(shipped))
	for _, s := range shipped {
		entries = append(entries, archive.Entry{
			Name: s.File,
			Size: s.Size,
			Open: func() (io.ReadCloser, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return openUnchanged(s.Path, recorded{name: s.File, size: s.Size, sha512: s.SHA512})
			},
		})
	}

	path := filepath.Join(e.Dir, "packages_npm.tar.gz")
	f, err := createNew(path)
	if err != nil {
		werr := fmt.Errorf("jobs: create archive: %w", err)
		emitFailedStep(emit, "archive", time.Since(start), werr)
		return report.ArchiveManifest{}, werr
	}
	sum := sha256.New()
	writeErr := archive.WriteTarGz(io.MultiWriter(f, sum), "out", entries)
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		werr := fmt.Errorf("jobs: write archive: %w", writeErr)
		emitFailedStep(emit, "archive", time.Since(start), werr)
		return report.ArchiveManifest{}, werr
	}
	st, err := os.Stat(path)
	if err != nil {
		werr := fmt.Errorf("jobs: stat archive: %w", err)
		emitFailedStep(emit, "archive", time.Since(start), werr)
		return report.ArchiveManifest{}, werr
	}
	emitStep(emit, "archive", store.Done, time.Since(start))
	return report.ArchiveManifest{SHA256: hex.EncodeToString(sum.Sum(nil)), Size: st.Size()}, nil
}

// writeReports is step 5: manifest.json and its signature, report.trivy.json,
// report.cdx.json, findings.csv and summary.md, all written next to the
// archive.
func (e *Export) writeReports(ctx context.Context, emit func(Event), shipped []shippedPackage, arch report.ArchiveManifest, key store.SigningKey) error {
	start := time.Now()
	emitStep(emit, "reports", store.Running, 0)

	// The shipped set's scan comes first: the manifest's check reads it
	// before signing.
	if err := e.writeTrivyReports(ctx, shipped); err != nil {
		emitFailedStep(emit, "reports", time.Since(start), err)
		return err
	}
	projected := e.projected()
	status := readAnalysisStatus(e.Analysis.Dir)
	if err := e.writeManifest(shipped, arch, key, projected, status); err != nil {
		emitFailedStep(emit, "reports", time.Since(start), err)
		return err
	}
	if err := e.writeFindingsCSV(); err != nil {
		emitFailedStep(emit, "reports", time.Since(start), err)
		return err
	}
	if err := e.writeSummary(shipped, arch, projected, status); err != nil {
		emitFailedStep(emit, "reports", time.Since(start), err)
		return err
	}
	emitStep(emit, "reports", store.Done, time.Since(start))
	return nil
}

// writeManifest marshals the manifest once, signs those bytes and writes
// the same bytes, so the signature covers exactly what a reader finds. The
// review is checked by the import's own rules first: an import keeps out a
// review it cannot read, and the reasons in it would be lost unseen.
func (e *Export) writeManifest(shipped []shippedPackage, arch report.ArchiveManifest, key store.SigningKey, projected *rank.Vector, status analysisStatus) error {
	review := ReviewOf(e.Analysis.Result, e.Request, projected)
	// The name goes as the store holds it: a name the import's rule refuses
	// drops the name only, never the review.
	review.Project = e.Project.Name
	review.CVEDatabase = cveDatabaseDay(status.TrivyDBDate)
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		return fmt.Errorf("jobs: the import would keep the review out: %w", err)
	}
	ships := map[string]bool{}
	for _, s := range shipped {
		ships[s.Name+"@"+s.Version] = true
	}
	var unshipped []string
	for _, a := range review.Added {
		if key := a.Name + "@" + a.Version; !ships[key] {
			unshipped = append(unshipped, key)
		}
	}
	if len(unshipped) > 0 {
		return fmt.Errorf("jobs: the review signs %s, which the archive does not ship: no probe the selection takes holds it; analyse the project again", strings.Join(unshipped, ", "))
	}
	if add := e.Analysis.Result.Add; add != nil {
		projectKeys, err := e.projectKeys()
		if err != nil {
			return err
		}
		if unsigned := unsignedNew(projectKeys, e.Request.Selection, review.Added, shipped); len(unsigned) > 0 {
			return fmt.Errorf("jobs: the archive ships %s, which the project did not hold and the review does not sign", strings.Join(unsigned, ", "))
		}
	}
	if e.Review.CVEWithoutFix == policy.Refuse {
		if err := e.checkShippedWithoutFix(); err != nil {
			return err
		}
	}
	entries := make([]report.PackageEntry, len(shipped))
	for i, s := range shipped {
		entries[i] = report.PackageEntry{
			Name: s.Name, Version: s.Version, File: s.File,
			OriginalIntegrity: s.Integrity, ShippedSHA512: s.SHA512, PublishConfigStripped: s.Stripped,
		}
	}
	m := report.Manifest{
		FormatVersion: report.ManifestFormatVersion,
		ToolVersion:   ToolVersion,
		AnalysisID:    e.Analysis.ID,
		CreatedAt:     time.Now().UTC(),
		Target:        e.Project.Target,
		Archive:       arch,
		Packages:      entries,
		Review:        &review,
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("jobs: encode manifest.json: %w", err)
	}
	if len(data) > archive.MaxManifestSize {
		return fmt.Errorf("jobs: manifest.json would be %d bytes, larger than the %d bytes the import reads", len(data), archive.MaxManifestSize)
	}
	sig, err := key.SignManifest(data)
	if err != nil {
		return fmt.Errorf("jobs: sign manifest.json: %w", err)
	}
	if err := e.Store.WriteFile(filepath.Join(e.Dir, "manifest.json"), data); err != nil {
		return fmt.Errorf("jobs: write manifest.json: %w", err)
	}
	if err := e.Store.WriteFile(filepath.Join(e.Dir, archive.SignatureFile), sig); err != nil {
		return fmt.Errorf("jobs: write %s: %w", archive.SignatureFile, err)
	}
	return nil
}

// unsignedNew is each shipped name@version that is neither the
// project's, nor a version the selection takes, nor signed: the
// selection signs a named package or a move's jump itself.
func unsignedNew(projectKeys []string, selection map[string][]string, signed []archive.ReviewAdded, shipped []shippedPackage) []string {
	known := map[string]bool{}
	for _, key := range projectKeys {
		known[key] = true
	}
	for name, versions := range selection {
		for _, v := range versions {
			known[name+"@"+v] = true
		}
	}
	for _, a := range signed {
		known[a.Name+"@"+a.Version] = true
	}
	var out []string
	for _, s := range shipped {
		if key := s.Name + "@" + s.Version; !known[key] {
			out = append(out, key)
		}
	}
	return out
}

// writeTrivyReports scans the exported set as its own CycloneDX document,
// so report.trivy.json and report.cdx.json describe exactly what ships,
// independently of the analysis' own candidate scans.
func (e *Export) writeTrivyReports(ctx context.Context, shipped []shippedPackage) error {
	components := make([]sbom.Component, len(shipped))
	for i, s := range shipped {
		components[i] = sbom.Component{Name: s.Name, Version: s.Version}
	}
	sbomPath := filepath.Join(e.Dir, "export.cdx-input.json")
	f, err := createNew(sbomPath)
	if err != nil {
		return fmt.Errorf("jobs: create %s: %w", sbomPath, err)
	}
	writeErr := sbom.WriteCycloneDX(f, components)
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("jobs: write exported sbom: %w", writeErr)
	}

	reportPath := filepath.Join(e.Dir, "report.trivy.json")
	if _, err := e.Trivy.ScanSBOM(ctx, sbomPath, reportPath); err != nil {
		return fmt.Errorf("jobs: scan exported set: %w", err)
	}
	cdxPath := filepath.Join(e.Dir, "report.cdx.json")
	if _, err := e.Trivy.ConvertToCycloneDX(ctx, reportPath, cdxPath); err != nil {
		return fmt.Errorf("jobs: convert exported report to cyclonedx: %w", err)
	}
	return nil
}

// writeFindingsCSV reads the analysis' own candidate scan, so the current
// and selected resolutions being compared are exactly what the analysis
// already resolved and scanned, and expands it with report.FindingsRows
// instead of the collapsed set rank.Index.Set gives: findings.csv needs
// one row per affected package. A dependency with
// several selected versions gets one report.DependencyResolution per
// version, each compared against the same current resolution, so
// findings.csv gets one row per selected version and vulnerability, as
// the spec's selected_version column implies.
func (e *Export) writeFindingsCSV() error {
	f, err := openRegularFile(filepath.Join(e.Analysis.Dir, "candidates.trivy.json"))
	if err != nil {
		return fmt.Errorf("jobs: read candidates.trivy.json: %w", err)
	}
	defer f.Close()
	findings, err := rank.ReadTrivyJSON(f)
	if err != nil {
		return fmt.Errorf("jobs: parse candidates.trivy.json: %w", err)
	}
	platform := npm.Platform{OS: e.Project.Target.OS, CPU: e.Project.Target.CPU, Libc: e.Project.Target.Libc}
	// An add's candidates resolve with the add, so its current versions
	// have no candidate lockfile: each compares with what the project
	// held, its own lockfile and scan, none for an add with no project.
	var held, combined []string
	if e.Analysis.Result.Add != nil {
		if held, findings, err = e.heldFindings(platform, findings); err != nil {
			return err
		}
		if combined, err = e.combinedKeys(platform); err != nil {
			return err
		}
	}
	ix := rank.NewIndex(findings)
	names := sortedKeys(e.Request.Selection)
	var deps []report.DependencyResolution
	for _, name := range names {
		versions := e.Request.Selection[name]
		if len(versions) == 0 {
			continue
		}
		current := currentVersionOf(e.Analysis.Result, name)
		var currentKeys []string
		if e.Analysis.Result.Add == nil {
			currentKeys, err = e.lockfileKeys(platform, name, current)
			if err != nil {
				return err
			}
		}
		for _, version := range versions {
			selectedKeys, err := e.lockfileKeys(platform, name, version)
			if err != nil {
				return err
			}
			if e.Analysis.Result.Add != nil {
				currentKeys = heldIn(held, combined, selectedKeys, name, current)
			}
			deps = append(deps, report.DependencyResolution{
				Name: name, CurrentVersion: current, SelectedVersion: version,
				CurrentKeys: currentKeys, SelectedKeys: selectedKeys,
			})
		}
	}

	out, err := createNew(filepath.Join(e.Dir, "findings.csv"))
	if err != nil {
		return fmt.Errorf("jobs: create findings.csv: %w", err)
	}
	writeErr := report.WriteFindingsCSV(out, report.FindingsRows(ix, deps))
	if closeErr := out.Close(); writeErr == nil {
		writeErr = closeErr
	}
	return writeErr
}

// heldIn is what an add's selected tree compares with: the moved
// dependency at its current version, and each held key of a name the
// tree holds that the combined lockfile no longer holds, and each held
// key the tree itself holds, which reads as the project held it. A held
// version the add keeps through another dependency still ships, so its
// findings are neither fixed nor remaining there; nor are a held
// package's outside the tree.
func heldIn(held, combined, selected []string, name, current string) []string {
	names := map[string]bool{name: true}
	for _, key := range selected {
		names[key[:max(strings.LastIndex(key, "@"), 0)]] = true
	}
	kept, tree := map[string]bool{}, map[string]bool{}
	for _, key := range combined {
		kept[key] = true
	}
	for _, key := range selected {
		tree[key] = true
	}
	var out []string
	for _, key := range held {
		if key == name+"@"+current || tree[key] || names[key[:max(strings.LastIndex(key, "@"), 0)]] && !kept[key] {
			out = append(out, key)
		}
	}
	return out
}

// combinedLockfile reads an add's combined lockfile. An analysis without
// one cannot tell what its add ships, so the export refuses it.
func (e *Export) combinedLockfile() ([]npm.LockPackage, error) {
	path := filepath.Join(e.Analysis.Dir, "combined", "pnpm-lock.yaml")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("jobs: the analysis has no combined resolve of the project with the add, so what the add ships is unknown; analyse the project again")
	}
	return e.readLockfile(path)
}

// combinedKeys reads the keys of an add's combined lockfile.
func (e *Export) combinedKeys(platform npm.Platform) ([]string, error) {
	pkgs, err := e.combinedLockfile()
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, p := range platform.Filter(pkgs) {
		keys = append(keys, p.Key())
	}
	return keys, nil
}

// projectKeys reads the keys of an add's before-lockfile, none for an
// add with no project.
func (e *Export) projectKeys() ([]string, error) {
	path := filepath.Join(e.Analysis.Dir, "project", "pnpm-lock.yaml")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	pkgs, err := e.readLockfile(path)
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(pkgs))
	for i, p := range pkgs {
		keys[i] = p.Key()
	}
	return keys, nil
}

// heldFindings reads an add's before-lockfile and its scan: the keys
// the project held and findings with the held packages' own added, each
// package scanned once. An add with no
// project has neither.
func (e *Export) heldFindings(platform npm.Platform, findings []rank.Finding) ([]string, []rank.Finding, error) {
	path := filepath.Join(e.Analysis.Dir, "project", "pnpm-lock.yaml")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, findings, nil
	}
	pkgs, err := e.readLockfile(path)
	if err != nil {
		return nil, nil, err
	}
	keys := []string{}
	for _, p := range platform.Filter(pkgs) {
		keys = append(keys, p.Key())
	}
	f, err := openRegularFile(filepath.Join(e.Analysis.Dir, "project.trivy.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("jobs: read project.trivy.json: %w", err)
	}
	defer f.Close()
	before, err := rank.ReadTrivyJSON(f)
	if err != nil {
		return nil, nil, fmt.Errorf("jobs: parse project.trivy.json: %w", err)
	}
	scanned := map[string]bool{}
	for _, f := range findings {
		scanned[f.Package+"@"+f.Version] = true
	}
	for _, f := range before {
		if !scanned[f.Package+"@"+f.Version] {
			findings = append(findings, f)
		}
	}
	return keys, findings, nil
}

// lockfileKeys reads the platform's keys of a candidate's lockfile,
// without each package drop reports.
func (e *Export) lockfileKeys(platform npm.Platform, name, version string) ([]string, error) {
	pkgs, err := e.readLockfile(e.candidateLockfilePath(name, version))
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(pkgs))
	for _, p := range platform.Filter(pkgs) {
		keys = append(keys, p.Key())
	}
	return keys, nil
}

func currentVersionOf(r Result, name string) string {
	for _, d := range r.Dependencies {
		if d.Name == name {
			return d.Current
		}
	}
	return ""
}

// analysisStatus reads the few fields of the analysis' status.json that
// summary.md and the manifest's review need. It is a local, minimal copy
// rather than the type analysis.go owns: a field this export cannot read
// stays at its zero value instead of failing the export over a report of
// secondary importance.
type analysisStatus struct {
	CreatedAt    time.Time `json:"createdAt"`
	TrivyVersion string    `json:"trivyVersion"`
	TrivyDBDate  time.Time `json:"trivyDbDate"`
}

// analysisStatusLimit bounds the analysis's status.json an export reads.
// A done analysis writes a few KiB there.
const analysisStatusLimit = 1 << 20

func readAnalysisStatus(dir string) analysisStatus {
	var status analysisStatus
	path := filepath.Join(dir, "status.json")
	data, err := readRegularFile(path, analysisStatusLimit)
	if err == nil {
		err = json.Unmarshal(data, &status)
	}
	if err != nil {
		// summary.md still gets written with zero dates and versions, and
		// the review with no database date: a report of secondary
		// importance should not fail the export over a status.json that
		// is missing or corrupt, but a silent miss here is hard to
		// diagnose from the outside.
		slog.Warn("jobs: could not read analysis status for summary.md and the review", "path", path, "error", err)
	}
	// One day for the review and summary.md, the UTC one.
	status.TrivyDBDate = status.TrivyDBDate.UTC()
	return status
}

// cveDatabaseDay is the day a review signs for the CVE database of t, in
// UTC, or "" for the zero time an analysis without a date records and for
// a year YYYY-MM-DD cannot write.
func cveDatabaseDay(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	if y := t.UTC().Year(); y < 0 || y > 9999 {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}

func (e *Export) writeSummary(shipped []shippedPackage, arch report.ArchiveManifest, projected *rank.Vector, status analysisStatus) error {

	var deps []report.DependencyChange
	var signals []report.SignalNote
	for _, d := range e.Analysis.Result.Dependencies {
		for _, selected := range e.Request.Selection[d.Name] {
			if selected == d.Current {
				continue
			}
			after := rank.Vector(d.Vector)
			if candidate, found := findCandidate(d.Candidates, selected); found {
				after = rank.Vector(candidate.Vector)
				for _, sig := range candidate.Signals {
					if !sig.Blocking {
						signals = append(signals, report.SignalNote{
							Dependency: d.Name, Version: selected,
							Signal: rank.Signal(sig.Name), Evidence: sig.Evidence,
						})
					}
				}
			}
			deps = append(deps, report.DependencyChange{
				Name: d.Name, CurrentVersion: d.Current, SelectedVersion: selected,
				Before: rank.Vector(d.Vector), After: after,
			})
		}
	}

	after, critical, high, err := e.exportedFindings()
	if err != nil {
		return err
	}

	s := report.Summary{
		AnalysisDate: status.CreatedAt, TrivyDBDate: status.TrivyDBDate, TrivyVersion: status.TrivyVersion,
		ToolVersion: ToolVersion, Target: e.Project.Target,
		Before: rank.Vector(e.Analysis.Result.Before), Projected: projected, After: &after,
		Dependencies: deps, RemainingCritical: critical, RemainingHigh: high,
		Signals: signals, ArchiveSize: arch.Size, ArchiveSHA256: arch.SHA256, PackageCount: len(shipped),
	}

	out, err := createNew(filepath.Join(e.Dir, "summary.md"))
	if err != nil {
		return fmt.Errorf("jobs: create summary.md: %w", err)
	}
	writeErr := report.WriteSummary(out, s)
	if closeErr := out.Close(); writeErr == nil {
		writeErr = closeErr
	}
	return writeErr
}

func findCandidate(cands []Candidate, version string) (Candidate, bool) {
	for _, c := range cands {
		if c.Version == version {
			return c, true
		}
	}
	return Candidate{}, false
}

// projected estimates the project once the selection applies, from the
// analysis' own project scan. A scan it cannot read leaves the row out of
// summary.md and the review rather than failing the export over a report.
func (e *Export) projected() *rank.Vector {
	path := filepath.Join(e.Analysis.Dir, "project.trivy.json")
	f, err := openRegularFile(path)
	if err != nil {
		slog.Warn("jobs: no project scan for summary.md", "path", path, "error", err)
		return nil
	}
	defer f.Close()
	findings, err := rank.ReadTrivyJSON(f)
	if err != nil {
		slog.Warn("jobs: unreadable project scan for summary.md", "path", path, "error", err)
		return nil
	}
	v := projectedFor(e.Analysis.Result, e.Request, findings)
	return &v
}

// checkShippedWithoutFix reads the shipped set's own scan and fails on
// any CVE no version fixes. Under refuse nothing without a fix ships: a
// reason in review.left covers a dependency the archive leaves out, never
// a package the archive carries.
func (e *Export) checkShippedWithoutFix() error {
	f, err := openRegularFile(filepath.Join(e.Dir, "report.trivy.json"))
	if err != nil {
		return fmt.Errorf("jobs: read report.trivy.json: %w", err)
	}
	defer f.Close()
	findings, err := rank.ReadTrivyJSON(f)
	if err != nil {
		return fmt.Errorf("jobs: parse report.trivy.json: %w", err)
	}
	for _, fnd := range findings {
		if strings.TrimSpace(fnd.FixedVersion) == "" {
			return fmt.Errorf("jobs: review.cveWithoutFix is refuse, yet the shipped set keeps %s %s with %s, which no version fixes", fnd.Package, fnd.Version, fnd.ID)
		}
	}
	return nil
}

// exportedFindings reads the export's own just-written report.trivy.json,
// so the After row and the remaining lists describe the set actually
// shipped, not the analysis' own picks. The row counts distinct
// vulnerabilities, the most serious severity winning, as the analysis does.
func (e *Export) exportedFindings() (after rank.Vector, critical, high []rank.Finding, err error) {
	f, err := openRegularFile(filepath.Join(e.Dir, "report.trivy.json"))
	if err != nil {
		return after, nil, nil, fmt.Errorf("jobs: read report.trivy.json: %w", err)
	}
	defer f.Close()
	findings, err := rank.ReadTrivyJSON(f)
	if err != nil {
		return after, nil, nil, fmt.Errorf("jobs: parse report.trivy.json: %w", err)
	}
	after = rank.VectorOf(rank.Index{"export": findings}.Set([]string{"export"}))
	for _, fnd := range findings {
		switch fnd.Severity {
		case rank.Critical:
			critical = append(critical, fnd)
		case rank.High:
			high = append(high, fnd)
		}
	}
	return after, critical, high, nil
}

// sortedKeys returns m's keys sorted, whatever the value type: it sorts
// both a selection's []string values and any plain map[string]string this
// file still builds.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// emitStep emits a "step" event with the payload shape analysis.go's
// stepData already defines, so both job kinds' step events share one
// TypeScript type on the frontend. err is nil for every state but Failed;
// emitFailedStep is the Failed-only call every step above actually uses,
// so the reason never ends up nowhere the way it would if only the
// server log recorded it.
func emitStep(emit func(Event), name string, state store.State, d time.Duration) {
	emit(Event{Kind: "step", Data: mustJSON(stepData{Name: name, State: state, DurationMs: d.Milliseconds()})})
}

// emitFailedStep is emitStep for state Failed, with the error that failed
// it. Run's record cleans the cause of server paths.
func emitFailedStep(emit func(Event), name string, d time.Duration, err error) {
	emit(Event{Kind: "step", Data: mustJSON(stepData{Name: name, State: store.Failed, DurationMs: d.Milliseconds(), Error: err.Error()})})
}

// progressEvent builds a "progress" event with analysis.go's progressData
// shape, reporting the running cache-hit count alongside it: only an
// export's download step calls this.
func progressEvent(done, total, cacheHits int) Event {
	return Event{Kind: "progress", Data: mustJSON(progressData{Step: "download", Done: done, Total: total, CacheHits: &cacheHits})}
}

// recheckMalicious asks OSV once more about every package an export
// ships, and refuses the export on a MAL- entry that names one, or when
// OSV does not answer: an unread list must never read as a clean one. It
// is the one read at seal, and it can only refuse. held reports a version
// the project's own files hold, which analysing again keeps: heldStep
// words the step that removes those it is given.
func recheckMalicious(ctx context.Context, c *osv.Client, shipped []osv.Package, held func(osv.Package) bool, heldStep func([]string) string, parallel int) error {
	if c == nil {
		// Analysing again meets the same missing address.
		return fmt.Errorf("jobs: %w: set SEALIFT_OSV_URL and restart sealift", errNoOSV)
	}
	listed, err := c.Malicious(ctx, shipped, max(parallel, 1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("jobs: OSV did not answer the malware check (%w): analyse again", err)
	}
	var hits, kept []string
	for _, p := range shipped {
		for _, e := range listed[p] {
			hits = append(hits, fmt.Sprintf("%s %s as %s", p.Name, p.Version, e.ID))
		}
		if len(listed[p]) > 0 && held(p) {
			kept = append(kept, p.Name+" "+p.Version)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	step := ": analyse again"
	if len(kept) > 0 {
		step = heldStep(shown(kept))
	}
	return fmt.Errorf("jobs: OSV malicious packages now lists %s%s", andList(shown(hits)), step)
}

// shown is list cut to shownProblems, with a count of the rest.
func shown(list []string) []string {
	if n := len(list); n > shownProblems {
		return append(list[:shownProblems:shownProblems], fmt.Sprintf("%d more", n-shownProblems))
	}
	return list
}
