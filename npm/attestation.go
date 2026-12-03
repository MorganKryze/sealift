package npm

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxAttestation bounds the registry's attestation answer: npm's run about
// 14 KiB for a provenance and its publish attestation.
const maxAttestation = 1 << 20

// maxAttestationText bounds a repository, a workflow, a ref and a builder.
const maxAttestationText = 255

const slsaProvenance = "https://slsa.dev/provenance/v1"

var errAttestationTooLarge = fmt.Errorf("answer over the %d MiB bound", maxAttestation>>20)

var errOffRegistry = errors.New("refused a redirect off the registry's host")

// Attestation is what a version's SLSA provenance, as the registry serves
// it, says about the build. sealift verifies no Sigstore signature: these
// are the registry's words.
type Attestation struct {
	Repository, Workflow, Ref, BuiltBy string
	LogIndex                           int64  // the transparency log entry of the provenance
	Statement                          string // sha256 hex of the DSSE payload's decoded bytes
}

// Attestation reads the provenance of a version at
// <registry>/-/npm/v1/attestations/<name>@<version>. Whether a version
// carries an attestation comes from its dist.attestations only: a caller
// reads this for a version whose dist.attestations is present, and
// ErrNotFound there means the statement was not read. Any answer it cannot
// read whole is an error, a statement whose subject is not this name and
// version included. The address comes from the registry's base and never
// from a document, and a redirect off the registry's host is refused.
func (c *Client) Attestation(ctx context.Context, name, version string) (Attestation, error) {
	if !ValidName(name) || !IsExactVersion(version) {
		return Attestation{}, fmt.Errorf("attestation %q@%q: not a package name and an exact version", name, version)
	}
	base, err := url.Parse(c.registry())
	if err != nil {
		return Attestation{}, fmt.Errorf("attestation %s@%s: registry address: %w", name, version, err)
	}
	var a Attestation
	u := c.registry() + "/-/npm/v1/attestations/" + url.PathEscape(name) + "@" + version
	err = c.doWith(ctx, onHost(c.httpClient(), base), u, "application/json", func(body io.Reader) error {
		lr := &io.LimitedReader{R: body, N: maxAttestation + 1}
		raw, err := io.ReadAll(lr)
		if err != nil {
			return err
		}
		if lr.N == 0 {
			return errAttestationTooLarge
		}
		a, err = readAttestation(raw, name, version)
		return err
	})
	if err != nil {
		return Attestation{}, fmt.Errorf("attestation %s@%s: %w", name, version, err)
	}
	return a, nil
}

func readAttestation(raw []byte, name, version string) (Attestation, error) {
	var doc struct {
		Attestations []struct {
			PredicateType string `json:"predicateType"`
			Bundle        struct {
				VerificationMaterial struct {
					TlogEntries []struct {
						LogIndex string `json:"logIndex"`
					} `json:"tlogEntries"`
				} `json:"verificationMaterial"`
				DSSE struct {
					Payload string `json:"payload"`
				} `json:"dsseEnvelope"`
			} `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Attestation{}, fmt.Errorf("answer is not JSON: %w", err)
	}
	for _, att := range doc.Attestations {
		if att.PredicateType != slsaProvenance {
			continue
		}
		entries := att.Bundle.VerificationMaterial.TlogEntries
		if len(entries) == 0 {
			return Attestation{}, errors.New("the provenance has no log entry")
		}
		logIndex, err := strconv.ParseInt(entries[0].LogIndex, 10, 64)
		if err != nil || logIndex < 0 {
			return Attestation{}, errors.New("the provenance's log index is not a number")
		}
		statement, err := base64.StdEncoding.DecodeString(att.Bundle.DSSE.Payload)
		if err != nil {
			return Attestation{}, errors.New("the provenance's payload is not base64")
		}
		var st struct {
			Subject []struct {
				Name string `json:"name"`
			} `json:"subject"`
			Predicate struct {
				BuildDefinition struct {
					ExternalParameters struct {
						Workflow struct {
							Repository string `json:"repository"`
							Path       string `json:"path"`
							Ref        string `json:"ref"`
						} `json:"workflow"`
					} `json:"externalParameters"`
				} `json:"buildDefinition"`
				RunDetails struct {
					Builder struct {
						ID string `json:"id"`
					} `json:"builder"`
				} `json:"runDetails"`
			} `json:"predicate"`
		}
		if err := json.Unmarshal(statement, &st); err != nil {
			return Attestation{}, fmt.Errorf("the provenance's statement is not JSON: %w", err)
		}
		// npm writes a scoped name's @ as %40 in the subject's package URL.
		purl := "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
		if !slices.ContainsFunc(st.Subject, func(s struct {
			Name string `json:"name"`
		}) bool {
			return s.Name == purl
		}) {
			return Attestation{}, fmt.Errorf("the provenance is not for %s", purl)
		}
		w := st.Predicate.BuildDefinition.ExternalParameters.Workflow
		sum := sha256.Sum256(statement)
		a := Attestation{
			Repository: printable(w.Repository),
			Workflow:   printable(w.Path),
			Ref:        printable(w.Ref),
			BuiltBy:    printable(st.Predicate.RunDetails.Builder.ID),
			LogIndex:   logIndex,
			Statement:  hex.EncodeToString(sum[:]),
		}
		if a.Repository == "" {
			return Attestation{}, errors.New("the provenance names no repository")
		}
		return a, nil
	}
	return Attestation{}, errors.New("the answer holds no SLSA provenance")
}

// onHost is hc refusing a redirect whose scheme or host is not base's.
func onHost(hc *http.Client, base *url.URL) *http.Client {
	checked := *hc
	checked.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("more than 10 redirects")
		}
		if req.URL.User != nil || req.URL.Scheme != base.Scheme || !strings.EqualFold(req.URL.Host, base.Host) {
			return errOffRegistry
		}
		return nil
	}
	return &checked
}

// printable is s without control, format or invalid characters, cut to at
// most maxAttestationText bytes on a character boundary.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxAttestationText {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
