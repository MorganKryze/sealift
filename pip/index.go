package pip

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxPageBytes = 32 << 20
	// maxProvenanceBytes and maxMetadataBytes bound a PEP 740 provenance
	// and a core metadata file: PyPI's run a few KiB.
	maxProvenanceBytes = 1 << 20
	maxMetadataBytes   = 1 << 20
	requestTimeout     = 60 * time.Second
	simpleJSON         = "application/vnd.pypi.simple.v1+json"
)

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrNotFound reports that the index does not know the project.
var ErrNotFound = errors.New("pip: not found on the index")

// ErrRefused reports an address, or a redirect to one, that the client
// does not request.
var ErrRefused = errors.New("pip: refused")

// ErrTooLarge reports an answer over its bound in bytes.
var ErrTooLarge = errors.New("pip: the index's answer is larger than its bound")

// StatusError is an index answer other than 200 or 404.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("pip: the index answered status %d", e.Code)
}

// IndexFile is one file of a release as the index lists it.
type IndexFile struct {
	Filename, URL, Sha256 string // URL is absolute, http or https
	Size                  int64
	RequiresPython        string
	Yanked                bool
	YankedReason          string
	UploadTime            time.Time // zero when the index gives none
	Provenance            string    // the PEP 740 address, "" when none
	ProvenanceKey         bool      // the page carries the provenance key
	Metadata              bool      // the index serves the core metadata
}

// Release is one version of a project with the files the index lists for it.
type Release struct {
	Version string
	Files   []IndexFile
	LeftOut int // files the page lists for the release that Files leaves out
}

// Client reads the JSON simple API of a package index.
type Client struct {
	Index string // the simple index base URL
	HTTP  *http.Client
}

type simplePage struct {
	Meta struct {
		APIVersion string `json:"api-version"`
	} `json:"meta"`
	Files    []pageFile `json:"files"`
	Versions []string   `json:"versions"` // from api-version 1.1; absent before
}

type pageFile struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python"`
	Yanked         json.RawMessage   `json:"yanked"`
	Size           int64             `json:"size"`
	UploadTime     string            `json:"upload-time"`
	Provenance     json.RawMessage   `json:"provenance"`
	CoreMetadata   json.RawMessage   `json:"core-metadata"`
	// The name PEP 658 first gave the core metadata key.
	DistInfoMetadata json.RawMessage `json:"data-dist-info-metadata"`
}

// Files lists the files the index publishes for one version of a project,
// source distributions included.
func (c *Client) Files(ctx context.Context, name, version string) ([]IndexFile, error) {
	files, _, err := c.ReleaseFiles(ctx, name, version)
	return files, err
}

// ReleaseFiles lists the files of one version of a project, as Files
// does, and reports whether the index names that version at all: in a
// file's name or, from api-version 1.1, in the page's versions list.
func (c *Client) ReleaseFiles(ctx context.Context, name, version string) (files []IndexFile, named bool, err error) {
	if !IsExactVersion(version) {
		return nil, false, fmt.Errorf("pip: %q is not a valid version", version)
	}
	pg, err := c.Page(ctx, name)
	if err != nil {
		return nil, false, err
	}
	return pg.ReleaseFiles(version)
}

// Page is a project's simple page, read once and asked many times.
type Page struct {
	url  *url.URL
	norm string
	pg   simplePage
}

// Page reads the simple page of a project.
func (c *Client) Page(ctx context.Context, name string) (*Page, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("pip: %q is not a valid project name", name)
	}
	norm := Normalize(name)
	pageURL, pg, err := c.page(ctx, norm)
	if err != nil {
		return nil, err
	}
	return &Page{url: pageURL, norm: norm, pg: pg}, nil
}

// ReleaseFiles lists the page's files of one version and reports whether
// the page names that version at all, as Client.ReleaseFiles does.
func (p *Page) ReleaseFiles(version string) (files []IndexFile, named bool, err error) {
	for _, e := range p.pg.Files {
		if !fileIsRelease(e.Filename, p.norm, version) {
			named = named || namesRelease(e.Filename, p.norm, version)
			continue
		}
		f, err := readFile(p.url, e)
		if err != nil {
			return nil, false, err
		}
		files = append(files, f)
	}
	named = named || len(files) > 0 || slices.ContainsFunc(p.pg.Versions, func(v string) bool { return SameVersion(v, version) })
	return files, named, nil
}

// oldDistExtensions are the kinds of file an index may still list beside
// wheels and sdists: eggs, other tarballs and built installers.
var oldDistExtensions = []string{".egg", ".tar.bz2", ".tar.xz", ".tgz", ".tbz", ".tar", ".exe", ".msi"}

// namesRelease reports whether file, a kind of distribution no install
// reads, names version of the project norm: name-version before its
// extension, or before the tags an egg adds, as in demo-1.0-py2.7.egg.
func namesRelease(file, norm, version string) bool {
	if len(file) > maxFileNameBytes || strings.ContainsAny(file, "/\\") {
		return false
	}
	for _, ext := range oldDistExtensions {
		stem, ok := strings.CutSuffix(file, ext)
		if !ok {
			continue
		}
		for i := 0; i < len(stem); i++ {
			if stem[i] != '-' || Normalize(stem[:i]) != norm {
				continue
			}
			rest := stem[i+1:]
			tagged, _, _ := strings.Cut(rest, "-")
			if SameVersion(rest, version) || SameVersion(tagged, version) {
				return true
			}
		}
	}
	return false
}

// Releases lists every release of a project the index publishes, newest
// first, each with its files. A file whose name gives no version of the
// project is left out. A file the page describes badly, such as an old
// sdist with an md5 hash only, is logged, left out and counted in LeftOut:
// its release stays listed, with no files when none other is usable.
func (c *Client) Releases(ctx context.Context, name string) ([]Release, error) {
	pg, err := c.Page(ctx, name)
	if err != nil {
		return nil, err
	}
	return pg.Releases(), nil
}

// Releases lists the page's releases, newest first, as Client.Releases
// does.
func (p *Page) Releases() []Release {
	norm, pageURL, pg := p.norm, p.url, p.pg
	byVersion := map[string]int{}
	var out []Release
	for _, e := range pg.Files {
		version, ok := releaseVersion(e.Filename, norm)
		if !ok {
			continue
		}
		key, _ := canonicalVersion(version)
		i, seen := byVersion[key]
		if !seen {
			i = len(out)
			byVersion[key] = i
			out = append(out, Release{Version: version})
		}
		f, err := readFile(pageURL, e)
		if err != nil {
			slog.Warn("pip: file left out", "project", norm, "err", err)
			out[i].LeftOut++
			continue
		}
		out[i].Files = append(out[i].Files, f)
	}
	slices.SortStableFunc(out, func(a, b Release) int { return CompareVersions(b.Version, a.Version) })
	return out
}

// page reads and decodes the simple page of a normalized project name.
func (c *Client) page(ctx context.Context, norm string) (*url.URL, simplePage, error) {
	var pg simplePage
	pageURL, err := url.Parse(strings.TrimSuffix(c.Index, "/") + "/" + norm + "/")
	if err != nil {
		return nil, pg, fmt.Errorf("pip: index URL: %w", err)
	}
	body, err := c.get(ctx, pageURL.String())
	if err != nil {
		return nil, pg, err
	}
	if err := json.Unmarshal(body, &pg); err != nil {
		return nil, pg, fmt.Errorf("pip: the page for %s is not valid JSON: %w", norm, err)
	}
	if v, _, _ := strings.Cut(pg.Meta.APIVersion, "."); v != "1" {
		return nil, pg, fmt.Errorf("pip: the page for %s has api-version %q, only 1.x is read", norm, pg.Meta.APIVersion)
	}
	return pageURL, pg, nil
}

// readFile checks one entry of a page and resolves its addresses against
// the page's.
func readFile(pageURL *url.URL, e pageFile) (IndexFile, error) {
	f := IndexFile{Filename: e.Filename, Size: e.Size, RequiresPython: e.RequiresPython}
	if e.URL == "" {
		return f, fmt.Errorf("pip: %s has no url", e.Filename)
	}
	ref, err := url.Parse(e.URL)
	if err != nil {
		return f, fmt.Errorf("pip: %s has an unreadable url", e.Filename)
	}
	abs := pageURL.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return f, fmt.Errorf("pip: %s has a url that is not http or https", e.Filename)
	}
	if abs.User != nil {
		return f, fmt.Errorf("pip: %s has a url with credentials", e.Filename)
	}
	abs.Fragment = ""
	f.URL = abs.String()
	f.Sha256 = strings.ToLower(e.Hashes["sha256"])
	if !sha256RE.MatchString(f.Sha256) {
		return f, fmt.Errorf("pip: %s has no valid sha256", e.Filename)
	}
	f.Yanked, f.YankedReason = readYanked(e.Yanked)
	if t, err := time.Parse(time.RFC3339Nano, e.UploadTime); err == nil {
		f.UploadTime = t
	}
	// A provenance address the page gives in another form, or one that
	// does not parse, reads as no key: the publisher is then not known.
	var prov *string
	if len(e.Provenance) > 0 && json.Unmarshal(e.Provenance, &prov) == nil {
		if prov == nil {
			f.ProvenanceKey = true
		} else if ref, err := url.Parse(*prov); err == nil && *prov != "" {
			f.Provenance, f.ProvenanceKey = pageURL.ResolveReference(ref).String(), true
		}
	}
	f.Metadata = servesMetadata(e.CoreMetadata) || servesMetadata(e.DistInfoMetadata)
	return f, nil
}

// servesMetadata reads a PEP 658 key: true or a hash object.
func servesMetadata(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var hashes map[string]string
	return json.Unmarshal(raw, &hashes) == nil && hashes != nil
}

// releaseVersion returns the version a wheel or source distribution of
// the project names, and false for any other file.
func releaseVersion(file, norm string) (string, bool) {
	if w, err := ParseWheelName(file); err == nil {
		return w.Version, Normalize(w.Name) == norm && IsExactVersion(w.Version)
	}
	for _, ext := range []string{".tar.gz", ".zip"} {
		stem, ok := strings.CutSuffix(file, ext)
		if !ok || len(file) > maxFileNameBytes || strings.ContainsAny(file, "/\\") {
			continue
		}
		for i := 0; i < len(stem); i++ {
			if stem[i] == '-' && Normalize(stem[:i]) == norm && IsExactVersion(stem[i+1:]) {
				return stem[i+1:], true
			}
		}
	}
	return "", false
}

// Licence returns the licence a file's core metadata states:
// License-Expression, else License, else "". It reads the metadata at the
// file's own address, held to the rule a download is held to, and errs
// when the index serves none or answers with a header block that carries
// no Metadata-Version, such as a proxy's sign-in page.
func (c *Client) Licence(ctx context.Context, f IndexFile) (string, error) {
	if !f.Metadata {
		return "", fmt.Errorf("pip: the index serves no core metadata for %s", f.Filename)
	}
	u, err := url.Parse(f.URL + ".metadata")
	if err != nil {
		return "", fmt.Errorf("pip: %s has an unreadable url", f.Filename)
	}
	if why := urlRefusal(u); why != "" {
		return "", fmt.Errorf("%w: the core metadata of %s has a url that %s", ErrRefused, f.Filename, why)
	}
	body, err := c.fetch(ctx, u.String(), "*/*", "", maxMetadataBytes, urlRefusal)
	if err != nil {
		return "", fmt.Errorf("pip: the core metadata of %s: %w", f.Filename, err)
	}
	headers := metadataHeaders(body)
	if headers["metadata-version"] == "" {
		return "", fmt.Errorf("pip: the core metadata of %s has no Metadata-Version", f.Filename)
	}
	if v := headers["license-expression"]; v != "" {
		return v, nil
	}
	return headers["license"], nil
}

// metadataHeaders reads the header block of a core metadata file, up to
// the first blank line, keyed by lower-case name; a repeated header keeps
// its first value. A continuation line joins its header with a space, less
// the "|" the format may put after its indent.
func metadataHeaders(body []byte) map[string]string {
	out := map[string]string{}
	last := ""
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(nil, maxMetadataBytes+1)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last != "" {
				more := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "|"))
				out[last] = strings.TrimSpace(out[last] + " " + more)
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		last = ""
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		if _, seen := out[key]; seen {
			continue
		}
		out[key], last = strings.TrimSpace(value), key
	}
	return out
}

// Publisher returns the repository a file's PEP 740 provenance attests.
// A page that carries the key as null gives no repository and attested
// false; a page with no such key, a provenance it cannot read or one that
// names no repository is an error. It refuses an address whose scheme and
// host are not the index's before any request.
func (c *Client) Publisher(ctx context.Context, f IndexFile) (repo string, attested bool, err error) {
	if !f.ProvenanceKey {
		return "", false, fmt.Errorf("pip: the index serves no provenance key for %s", f.Filename)
	}
	if f.Provenance == "" {
		return "", false, nil
	}
	index, err := url.Parse(c.Index)
	if err != nil {
		return "", false, fmt.Errorf("pip: index URL: %w", err)
	}
	onIndex := onHostOf(index)
	u, err := url.Parse(f.Provenance)
	if err != nil {
		return "", false, fmt.Errorf("pip: the provenance of %s has an unreadable url", f.Filename)
	}
	if why := onIndex(u); why != "" {
		return "", false, fmt.Errorf("%w: the provenance of %s has a url that %s", ErrRefused, f.Filename, why)
	}
	body, err := c.fetch(ctx, u.String(), "application/vnd.pypi.integrity.v1+json, application/json", "", maxProvenanceBytes, onIndex)
	if err != nil {
		return "", false, fmt.Errorf("pip: the provenance of %s: %w", f.Filename, err)
	}
	var prov struct {
		Bundles []struct {
			Publisher struct {
				Repository string `json:"repository"`
			} `json:"publisher"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(body, &prov); err != nil {
		return "", false, fmt.Errorf("pip: the provenance of %s is not valid JSON: %w", f.Filename, err)
	}
	for _, b := range prov.Bundles {
		if b.Publisher.Repository != "" {
			return b.Publisher.Repository, true, nil
		}
	}
	return "", false, fmt.Errorf("pip: the provenance of %s names no repository", f.Filename)
}

// Bounds on the roles of a project.
const (
	maxRoles    = 100
	maxRoleText = 100 // characters in a role or an account
)

// Role is an account with a role on a project, such as Owner or Maintainer.
type Role struct{ Role, User string }

// Roles reads the accounts with a role on a project from the index's JSON
// API at <index root>/pypi/<name>/json, the index root being the index URL
// without its last "simple" segment. served is false when the answer has
// no ownership, as an index that mirrors the files only. It refuses an
// address or a redirect off the index's host, and an answer it cannot read
// whole is an error, never roles not served: an ownership with no roles
// list, or a role with no account or no role name, among them. The roles
// are their current state on the index, sorted by account then role.
func (c *Client) Roles(ctx context.Context, name string) (roles []Role, served bool, err error) {
	if !ValidName(name) {
		return nil, false, fmt.Errorf("pip: %q is not a project name", name)
	}
	norm := Normalize(name)
	index, err := url.Parse(c.Index)
	if err != nil {
		return nil, false, fmt.Errorf("pip: index URL: %w", err)
	}
	root := strings.TrimSuffix(index.Path, "/")
	if base := root[strings.LastIndex(root, "/")+1:]; base == "simple" || base == "+simple" {
		root = strings.TrimSuffix(root, base)
	} else {
		root += "/"
	}
	u := &url.URL{Scheme: index.Scheme, Host: index.Host, Path: root + "pypi/" + norm + "/json"}
	onIndex := onHostOf(index)
	body, err := c.fetch(ctx, u.String(), "application/json", "", maxPageBytes, onIndex)
	if err != nil {
		return nil, false, fmt.Errorf("pip: the roles of %s: %w", norm, err)
	}
	var doc struct {
		Ownership json.RawMessage `json:"ownership"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false, fmt.Errorf("pip: the roles of %s are not valid JSON: %w", norm, err)
	}
	if len(doc.Ownership) == 0 || string(doc.Ownership) == "null" {
		return nil, false, nil
	}
	var own struct {
		Roles []struct {
			Role string `json:"role"`
			User string `json:"user"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(doc.Ownership, &own); err != nil {
		return nil, false, fmt.Errorf("pip: the roles of %s cannot be read: %w", norm, err)
	}
	if own.Roles == nil {
		return nil, false, fmt.Errorf("pip: the ownership of %s lists no roles", norm)
	}
	if len(own.Roles) > maxRoles {
		return nil, false, fmt.Errorf("pip: %s lists %d roles, over the bound of %d roles", norm, len(own.Roles), maxRoles)
	}
	roles = make([]Role, 0, len(own.Roles))
	for _, r := range own.Roles {
		role := Role{Role: printable(r.Role), User: printable(r.User)}
		if role.Role == "" || role.User == "" {
			return nil, false, fmt.Errorf("pip: %s lists a role with no account or no role name", norm)
		}
		roles = append(roles, role)
	}
	slices.SortFunc(roles, func(a, b Role) int {
		if c := strings.Compare(a.User, b.User); c != 0 {
			return c
		}
		return strings.Compare(a.Role, b.Role)
	})
	return roles, true, nil
}

// printable is s without control, format or invalid characters, cut to
// maxRoleText characters.
func printable(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if n == maxRoleText {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func readYanked(raw json.RawMessage) (bool, string) {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return true, s
	}
	return false, ""
}

func (c *Client) get(ctx context.Context, u string) ([]byte, error) {
	return c.fetch(ctx, u, simpleJSON, simpleJSON, maxPageBytes, nil)
}

// onHostOf is a redirect rule for fetch: a url with user information or
// another scheme or host than index's is refused.
func onHostOf(index *url.URL) func(*url.URL) string {
	return func(u *url.URL) string {
		if u.User != nil || u.Scheme != index.Scheme || !strings.EqualFold(u.Host, index.Host) {
			return "is not on the index's host"
		}
		return ""
	}
}

// fetch reads u within limit bytes and requestTimeout. wantType, when
// set, is the only media type it accepts. redirect, when set, says why a
// redirect may not be followed, or returns "".
func (c *Client) fetch(ctx context.Context, u, accept, wantType string, limit int64, redirect func(*url.URL) string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("pip: index request: %w", err)
	}
	req.Header.Set("Accept", accept)
	hc := http.Client{}
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	if redirect != nil {
		hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("more than 10 redirects")
			}
			if why := redirect(req.URL); why != "" {
				return fmt.Errorf("%w: a redirect to a url that %s", ErrRefused, why)
			}
			return nil
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pip: index request: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, &StatusError{Code: resp.StatusCode}
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); wantType != "" && mt != wantType {
		return nil, fmt.Errorf("pip: the index answered %q, not the JSON simple API", mt)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("pip: reading the index's answer: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w of %d MiB", ErrTooLarge, limit>>20)
	}
	return body, nil
}

// fileIsRelease reports whether a file name is a wheel or a source
// distribution of the project at the version.
func fileIsRelease(file, norm, version string) bool {
	if w, err := ParseWheelName(file); err == nil {
		return Normalize(w.Name) == norm && SameVersion(w.Version, version)
	}
	for _, ext := range []string{".tar.gz", ".zip"} {
		stem, ok := strings.CutSuffix(file, ext)
		if !ok || len(file) > maxFileNameBytes || strings.ContainsAny(file, "/\\") {
			continue
		}
		for i := 0; i < len(stem); i++ {
			if stem[i] == '-' && Normalize(stem[:i]) == norm && SameVersion(stem[i+1:], version) {
				return true
			}
		}
	}
	return false
}

// Blocking says why no wheel was chosen.
type Blocking string

const (
	// SourceOnly means the release has source distributions and no wheel.
	SourceOnly Blocking = "source-only"
	// OtherPlatforms means every wheel is for another interpreter or platform.
	OtherPlatforms Blocking = "other-platforms"
	// NoFiles means the index lists no file for the version.
	NoFiles Blocking = "no-files"
	// RequiresPython means the target's tags accept a wheel whose
	// Requires-Python refuses the target's Python.
	RequiresPython Blocking = "requires-python"
)

// ChooseWheel picks the wheel the target's installer prefers. The second
// result is empty when a wheel is chosen.
func ChooseWheel(files []IndexFile, p Platform) (IndexFile, Blocking) {
	best, _, kind := chooseWheel(files, p)
	return best, kind
}

// chooseWheel is ChooseWheel, with the wheel the target's tags accept and
// would prefer when only its Requires-Python, readable, refuses it.
func chooseWheel(files []IndexFile, p Platform) (best, refused IndexFile, kind Blocking) {
	if len(files) == 0 {
		return IndexFile{}, IndexFile{}, NoFiles
	}
	tags, err := Tags(p)
	if err != nil {
		return IndexFile{}, IndexFile{}, OtherPlatforms
	}
	rank := make(map[Tag]int, len(tags))
	for i, t := range tags {
		rank[t] = i
	}
	var bestName, refusedName WheelName
	bestRank, refusedRank := -1, -1
	sawWheel := false
	for _, f := range files {
		w, err := ParseWheelName(f.Filename)
		if err != nil {
			continue
		}
		sawWheel = true
		r := -1
		for _, t := range w.Tags {
			if i, ok := rank[t]; ok && (r < 0 || i < r) {
				r = i
			}
		}
		if r < 0 {
			continue
		}
		if !requiresPythonAllows(f.RequiresPython, p.Python) {
			if _, ok := readSpec(f.RequiresPython); ok && (refusedRank < 0 || r < refusedRank || (r == refusedRank && preferred(f, w, refused, refusedName))) {
				refused, refusedName, refusedRank = f, w, r
			}
			continue
		}
		if bestRank < 0 || r < bestRank || (r == bestRank && preferred(f, w, best, bestName)) {
			best, bestName, bestRank = f, w, r
		}
	}
	switch {
	case bestRank >= 0:
		return best, IndexFile{}, ""
	case refusedRank >= 0:
		return IndexFile{}, refused, RequiresPython
	case sawWheel:
		return IndexFile{}, IndexFile{}, OtherPlatforms
	default:
		return IndexFile{}, IndexFile{}, SourceOnly
	}
}

// NeedsPython reads, for files ChooseWheel refuses as RequiresPython, the
// Requires-Python of the wheel the target would prefer, in one spelling,
// and the lowest Python above the target's, written 3.<minor>.<patch>,
// that one of its clauses names and with which ChooseWheel picks a wheel.
// python is empty when no clause names one; both are empty for files
// ChooseWheel does not refuse as RequiresPython.
func NeedsPython(files []IndexFile, p Platform) (spec, python string) {
	_, refused, kind := chooseWheel(files, p)
	if kind != RequiresPython {
		return "", ""
	}
	clauses, _ := readSpec(refused.RequiresPython)
	spec = strings.Join(clauses, ", ")
	target, ok := releaseOf(p.Python)
	if !ok {
		return spec, ""
	}
	var lows [][]int
	for _, c := range clauses {
		op := strings.TrimRight(c, "0123456789.*")
		v, ok := releaseOf(strings.TrimSuffix(c[len(op):], ".*"))
		if !ok || op == "<" || op == "<=" || op == "!=" {
			continue
		}
		v = append(v, 0, 0)[:3]
		if op == ">" {
			v[2]++
		}
		lows = append(lows, v)
	}
	slices.SortFunc(lows, compareRelease)
	for _, v := range lows {
		at := p
		at.Python = fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
		if v[0] != 3 || v[1] > 999 || v[2] > 999 || compareRelease(v, target) <= 0 || !requiresPythonAllows(spec, at.Python) {
			continue
		}
		if _, kind := ChooseWheel(files, at); kind == "" {
			return spec, at.Python
		}
	}
	return spec, ""
}

// maxSpecBytes bounds the Requires-Python NeedsPython reads, as the index
// writes it and as NeedsPython writes it back.
const maxSpecBytes = 200

// readSpec returns the clauses of a requires-python specifier, each
// written as its operator then its version with no space, when every
// clause is one requiresPythonAllows reads and the clauses joined by ", "
// fit in maxSpecBytes.
func readSpec(spec string) ([]string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || len(spec) > maxSpecBytes {
		return nil, false
	}
	var clauses []string
	for _, clause := range strings.Split(spec, ",") {
		clause = strings.TrimSpace(clause)
		if _, valid := clauseAllows(clause, []int{3}); !valid {
			return nil, false
		}
		for _, o := range operators {
			if rest, ok := strings.CutPrefix(clause, o); ok {
				clauses = append(clauses, o+strings.TrimSpace(rest))
				break
			}
		}
	}
	if len(strings.Join(clauses, ", ")) > maxSpecBytes {
		return nil, false
	}
	return clauses, true
}

// preferred reports whether a beats b on equal rank: the higher build tag,
// then the file name ascending.
func preferred(a IndexFile, aw WheelName, b IndexFile, bw WheelName) bool {
	if c := compareBuild(aw.Build, bw.Build); c != 0 {
		return c > 0
	}
	return a.Filename < b.Filename
}

// compareBuild orders build tags by their leading number, then as text; no
// tag ranks below any tag.
func compareBuild(a, b string) int {
	na, ra := splitBuild(a)
	nb, rb := splitBuild(b)
	if na != nb {
		if na > nb {
			return 1
		}
		return -1
	}
	return strings.Compare(ra, rb)
}

func splitBuild(s string) (int, string) {
	if s == "" {
		return -1, ""
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.Atoi(s[:i])
	if err != nil {
		n = 1 << 30
	}
	return n, s[i:]
}

// requiresPythonAllows evaluates a requires-python specifier against a
// version. A specifier it cannot read allows nothing.
func requiresPythonAllows(spec, python string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return true
	}
	target, ok := releaseOf(python)
	if !ok {
		return false
	}
	for _, clause := range strings.Split(spec, ",") {
		ok, valid := clauseAllows(strings.TrimSpace(clause), target)
		if !valid || !ok {
			return false
		}
	}
	return true
}

var operators = []string{"===", "~=", "==", "!=", "<=", ">=", "<", ">"}

func clauseAllows(clause string, target []int) (allowed, valid bool) {
	var op string
	for _, o := range operators {
		if strings.HasPrefix(clause, o) {
			op = o
			break
		}
	}
	if op == "" || op == "===" {
		return false, false
	}
	operand := strings.TrimSpace(clause[len(op):])
	wild := false
	if op == "==" || op == "!=" {
		if s, ok := strings.CutSuffix(operand, ".*"); ok {
			operand, wild = s, true
		}
	}
	v, ok := releaseOf(operand)
	if !ok {
		return false, false
	}
	switch op {
	case "~=":
		if len(v) < 2 {
			return false, false
		}
		prefix := v[:len(v)-1]
		return compareRelease(target, v) >= 0 && hasPrefix(target, prefix), true
	case "==", "!=":
		eq := compareRelease(target, v) == 0
		if wild {
			eq = hasPrefix(target, v)
		}
		return eq == (op == "=="), true
	}
	c := compareRelease(target, v)
	switch op {
	case ">=":
		return c >= 0, true
	case ">":
		return c > 0, true
	case "<=":
		return c <= 0, true
	default:
		return c < 0, true
	}
}

// releaseOf reads a plain dotted release such as 3.11.2.
func releaseOf(s string) ([]int, bool) {
	if s == "" || len(s) > maxVersionBytes {
		return nil, false
	}
	var out []int
	for _, seg := range strings.Split(s, ".") {
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 || seg[0] == '+' || seg[0] == '-' {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func compareRelease(a, b []int) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

func hasPrefix(v, prefix []int) bool {
	return len(v) >= len(prefix) && slices.Equal(v[:len(prefix)], prefix)
}

// CompareVersions orders two PEP 440 versions: -1, 0 or 1. A string that
// is not a version sorts below every version.
func CompareVersions(a, b string) int {
	va, okA := parseVersion(a)
	vb, okB := parseVersion(b)
	if !okA || !okB {
		return boolCompare(okA, okB)
	}
	if c := compareNumber(va.epoch, vb.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(va.release), len(vb.release)); i++ {
		x, y := "0", "0"
		if i < len(va.release) {
			x = va.release[i]
		}
		if i < len(vb.release) {
			y = vb.release[i]
		}
		if c := compareNumber(x, y); c != 0 {
			return c
		}
	}
	if c := va.preRank() - vb.preRank(); c != 0 {
		return sign(c)
	}
	if va.pre != "" {
		if c := strings.Compare(va.pre, vb.pre); c != 0 {
			return c // a, b and rc sort as text
		}
		if c := compareNumber(va.preN, vb.preN); c != 0 {
			return c
		}
	}
	if c := boolCompare(va.post != "", vb.post != ""); c != 0 {
		return c
	}
	if c := compareNumber(va.post, vb.post); c != 0 {
		return c
	}
	if c := boolCompare(va.dev == "", vb.dev == ""); c != 0 {
		return c
	}
	return compareNumber(va.dev, vb.dev)
}

// PreRelease reports whether a PEP 440 version is a pre-release or a
// development release.
func PreRelease(v string) bool {
	p, ok := parseVersion(v)
	return ok && (p.pre != "" || p.dev != "")
}

// Major returns the first release number of a PEP 440 version, after its
// epoch when it has one, and "" for a string that is not a version.
func Major(v string) string {
	p, ok := parseVersion(v)
	switch {
	case !ok:
		return ""
	case p.epoch != "0":
		return p.epoch + "!" + p.release[0]
	default:
		return p.release[0]
	}
}

// version holds the parts of a PEP 440 version, each number without its
// leading zeros; post and dev are "" when absent and "0" when present
// with no number.
type version struct {
	epoch     string
	release   []string
	pre, preN string // pre is a, b or rc
	post, dev string
}

// preRank places a version before its pre-releases (a development
// release of the final), among them, or after them.
func (v version) preRank() int {
	switch {
	case v.pre != "":
		return 1
	case v.post == "" && v.dev != "":
		return 0
	default:
		return 2
	}
}

func parseVersion(s string) (version, bool) {
	if len(s) > maxVersionBytes {
		return version{}, false
	}
	m := versionRE.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return version{}, false
	}
	v := version{epoch: number(m[1])}
	for _, seg := range strings.Split(m[2], ".") {
		v.release = append(v.release, number(seg))
	}
	if m[3] != "" {
		v.pre = map[string]string{"alpha": "a", "a": "a", "beta": "b", "b": "b", "preview": "rc", "pre": "rc", "c": "rc", "rc": "rc"}[m[3]]
		v.preN = number(m[4])
	}
	switch {
	case m[5] != "":
		v.post = number(m[5])
	case m[6] != "":
		v.post = number(m[7])
	}
	if m[8] != "" {
		v.dev = number(m[9])
	}
	return v, true
}

// compareNumber orders two decimal strings with no leading zeros, of any
// length; "" sorts below every number.
func compareNumber(a, b string) int {
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func boolCompare(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	default:
		return 0
	}
}
