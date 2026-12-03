package npm

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// sigstoreAttestations is the answer registry.npmjs.org gave on 2026-12-03
// at /-/npm/v1/attestations/sigstore@3.0.0, with each log entry's inclusion
// proof dropped: its checkpoint text holds a character this repository keeps
// out, and the reader never looks at it.
func sigstoreAttestations(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/attestations-sigstore-3.0.0.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// attestationsOf builds an answer holding one SLSA provenance whose DSSE
// payload is statement, logged at logIndex.
func attestationsOf(statement, logIndex string) []byte {
	payload := base64.StdEncoding.EncodeToString([]byte(statement))
	return fmt.Appendf(nil, `{"attestations":[
	  {"predicateType":"https://github.com/npm/attestation/tree/main/specs/publish/v0.1","bundle":{"verificationMaterial":{"tlogEntries":[{"logIndex":"1"}]},"dsseEnvelope":{"payload":"e30=","payloadType":"application/vnd.in-toto+json"}}},
	  {"predicateType":"https://slsa.dev/provenance/v1","bundle":{"verificationMaterial":{"tlogEntries":[{"logIndex":%q}]},"dsseEnvelope":{"payload":%q,"payloadType":"application/vnd.in-toto+json"}}}
	]}`, logIndex, payload)
}

// provenanceFor is a statement whose subject is name@version, built from
// the repository https://github.com/a/b.
func provenanceFor(subject string) string {
	return fmt.Sprintf(`{"subject":[{"name":%q}],"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":"https://github.com/a/b","path":"w.yml","ref":"refs/tags/v1"}}}}}`, subject)
}

func attestationServer(t *testing.T, body []byte) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestAttestationReadsTheRepositoryWorkflowRefAndLogEntryOfAProvenance(t *testing.T) {
	srv, _ := attestationServer(t, sigstoreAttestations(t))
	a, err := testClient(srv.URL).Attestation(context.Background(), "sigstore", "3.0.0")
	if err != nil {
		t.Fatal(err)
	}
	want := Attestation{
		Repository: "https://github.com/sigstore/sigstore-js",
		Workflow:   ".github/workflows/release.yml",
		Ref:        "refs/heads/main",
		BuiltBy:    "https://github.com/actions/runner/github-hosted",
		LogIndex:   139985224,
		Statement:  "a15409bf4aa20b7e93e3aafbe39e11705ee02c213d77c9c45c17cbed39c3238a",
	}
	if a != want {
		t.Errorf("Attestation = %+v\nwant %+v", a, want)
	}
}

func TestAttestationHashesTheStatementsPayload(t *testing.T) {
	body := sigstoreAttestations(t)
	var doc struct {
		Attestations []struct {
			PredicateType string `json:"predicateType"`
			Bundle        struct {
				DSSE struct {
					Payload string `json:"payload"`
				} `json:"dsseEnvelope"`
			} `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	var payload string
	for _, a := range doc.Attestations {
		if a.PredicateType == "https://slsa.dev/provenance/v1" {
			payload = a.Bundle.DSSE.Payload
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(decoded)
	text := sha256.Sum256([]byte(payload))

	srv, _ := attestationServer(t, body)
	a, err := testClient(srv.URL).Attestation(context.Background(), "sigstore", "3.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if a.Statement != hex.EncodeToString(sum[:]) {
		t.Errorf("Statement = %s, want the sha256 of the decoded payload %x", a.Statement, sum)
	}
	if a.Statement == hex.EncodeToString(text[:]) {
		t.Error("Statement is the sha256 of the base64 text, not of the statement")
	}
}

func TestAttestationBuildsTheAddressFromTheRegistrysBaseAndNeverFollowsTheDocumentsURL(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write(sigstoreAttestations(t))
	}))
	defer other.Close()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/mirror/npm/@scope%2Fpkg":
			fmt.Fprintf(w, `{"name":"@scope/pkg","versions":{"1.0.0":{"version":"1.0.0","dist":{"attestations":{"url":%q}}}}}`, other.URL+"/-/npm/v1/attestations/@scope%2fpkg@1.0.0")
		case "/mirror/npm/-/npm/v1/attestations/@scope%2Fpkg@1.0.0":
			_, _ = w.Write(attestationsOf(provenanceFor("pkg:npm/%40scope/pkg@1.0.0"), "7"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := testClient(srv.URL + "/mirror/npm/")
	if _, err := c.Packument(context.Background(), "@scope/pkg"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Attestation(context.Background(), "@scope/pkg", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if want := "/mirror/npm/-/npm/v1/attestations/@scope%2Fpkg@1.0.0"; len(paths) != 2 || paths[1] != want {
		t.Errorf("registry paths = %q, want the packument then %s", paths, want)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the document's url got %d requests, want 0", n)
	}

	redirect := httptest.NewServer(http.RedirectHandler(other.URL+"/-/npm/v1/attestations/sigstore@3.0.0", http.StatusFound))
	defer redirect.Close()
	_, err := testClient(redirect.URL).Attestation(context.Background(), "sigstore", "3.0.0")
	if err == nil || !strings.Contains(err.Error(), "registry's host") {
		t.Errorf("a redirect off the registry's host: err = %v, want a refusal naming the registry's host", err)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("a redirect reached another host %d times, want 0", n)
	}

	tlsRegistry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+r.URL.Path, http.StatusFound)
	}))
	defer tlsRegistry.Close()
	c = testClient(tlsRegistry.URL)
	c.HTTP = tlsRegistry.Client()
	if _, err := c.Attestation(context.Background(), "sigstore", "3.0.0"); err == nil || !strings.Contains(err.Error(), "registry's host") {
		t.Errorf("a redirect to plain http on the same host: err = %v, want a refusal naming the registry's host", err)
	}

	for _, c := range []struct{ name, version string }{{"../x", "1.0.0"}, {"pkg", "^1.0.0"}, {"pkg", "1.0.0/../../x"}} {
		srv, paths := attestationServer(t, sigstoreAttestations(t))
		if _, err := testClient(srv.URL).Attestation(context.Background(), c.name, c.version); err == nil || len(*paths) != 0 {
			t.Errorf("Attestation(%q, %q) = %v after %d requests, want a refusal before any", c.name, c.version, err, len(*paths))
		}
	}
}

func TestAttestationAnswersNotFoundForAVersionWithNone(t *testing.T) {
	// registry.npmjs.org answered {"error":"Not found"} with 404 for
	// left-pad@1.3.0 on 2026-12-03.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"Not found"}`))
	}))
	defer srv.Close()
	_, err := testClient(srv.URL).Attestation(context.Background(), "left-pad", "1.3.0")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

// TestAttestationRefusesAnAnswerItCannotRead covers the answers that must
// never read as an attestation with empty fields: an error status, a body
// that is not JSON, no provenance, a payload or a log entry that does not
// decode.
func TestAttestationRefusesAnAnswerItCannotRead(t *testing.T) {
	statement := provenanceFor("pkg:npm/pkg@1.0.0")
	for _, c := range []struct {
		name   string
		status int
		body   string
	}{
		{"an error status", http.StatusInternalServerError, `{}`},
		{"not JSON", http.StatusOK, `<html>`},
		{"no provenance", http.StatusOK, `{"attestations":[{"predicateType":"https://github.com/npm/attestation/tree/main/specs/publish/v0.1","bundle":{}}]}`},
		{"no attestation", http.StatusOK, `{"attestations":[]}`},
		{"a payload that is not base64", http.StatusOK, strings.Replace(string(attestationsOf(statement, "7")), `"payload":"ey`, `"payload":"!!`, 1)},
		{"a statement that is not JSON", http.StatusOK, string(attestationsOf(`not json`, "7"))},
		{"a log index that is not a number", http.StatusOK, string(attestationsOf(statement, "seven"))},
		{"a negative log index", http.StatusOK, string(attestationsOf(statement, "-1"))},
		{"no subject", http.StatusOK, string(attestationsOf(`{"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":"https://github.com/a/b"}}}}}`, "7"))},
		{"another package's subject", http.StatusOK, string(attestationsOf(provenanceFor("pkg:npm/other@1.0.0"), "7"))},
		{"another version's subject", http.StatusOK, string(attestationsOf(provenanceFor("pkg:npm/pkg@1.0.1"), "7"))},
		{"no log entry", http.StatusOK, strings.Replace(string(attestationsOf(statement, "7")), `[{"logIndex":"7"}]`, `[]`, 1)},
		{"no repository", http.StatusOK, string(attestationsOf(`{"subject":[{"name":"pkg:npm/pkg@1.0.0"}],"predicate":{}}`, "7"))},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			a, err := testClient(srv.URL).Attestation(context.Background(), "pkg", "1.0.0")
			if err == nil || errors.Is(err, ErrNotFound) || a != (Attestation{}) {
				t.Errorf("Attestation = %+v, %v; want an error other than not found", a, err)
			}
			if err != nil && !strings.Contains(err.Error(), "pkg@1.0.0") {
				t.Errorf("err = %v, want the package named", err)
			}
		})
	}
}

func TestAttestationKeepsItsTextsPrintableAndCutToTheirBound(t *testing.T) {
	long := "https://github.com/a/" + strings.Repeat("b", 300)
	statement := fmt.Sprintf(`{"subject":[{"name":"pkg:npm/pkg@1.0.0"}],"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":%q,"path":"w\u0007.yml\n","ref":"refs/heads/ma\u202ein"}}},"runDetails":{"builder":{"id":"x"}}}}`, long)
	srv, _ := attestationServer(t, attestationsOf(statement, "42"))
	a, err := testClient(srv.URL).Attestation(context.Background(), "pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if a.Repository != long[:255] || a.Workflow != "w.yml" || a.Ref != "refs/heads/main" || a.LogIndex != 42 {
		t.Errorf("Attestation = %+v; want the repository cut to 255 bytes and no control or format character", a)
	}
}

func TestAttestationRefusesAnAnswerPastItsBound(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write(sigstoreAttestations(t))
		pad := make([]byte, maxAttestation)
		for i := range pad {
			pad[i] = ' '
		}
		_, _ = w.Write(pad)
	}))
	defer srv.Close()
	a, err := testClient(srv.URL).Attestation(context.Background(), "sigstore", "3.0.0")
	if err == nil || a != (Attestation{}) {
		t.Fatalf("Attestation = %+v, %v; want a refusal past the %d-byte bound", a, err, maxAttestation)
	}
	if !strings.Contains(err.Error(), "sigstore@3.0.0") || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("err = %v, want the package and the bound named", err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("registry asked %d times, want 1: an oversized answer does not shrink on retry", n)
	}
}
