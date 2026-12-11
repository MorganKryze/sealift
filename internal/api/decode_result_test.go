package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/internal/tools"
)

// An analysis written before CVE ids existed carries no "cves" field, and
// older ones may carry null arrays; the contract marks every one of these
// arrays required, and the review screen reads their length.
func TestDecodeAnalysisResultFillsArraysMissingFromOlderAnalyses(t *testing.T) {
	raw := json.RawMessage(`{
		"target": {"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},
		"before": [0,1,0,0,0],
		"dependencies": [{"name":"lodash","current":"4.17.20","best":"4.17.21","vector":[0,1,0,0,0],
			"candidates": [{"version":"4.17.21","vector":[0,0,0,0,0],"signals":null,"key":true,"resolved":true}]}],
		"warnings": null
	}`)

	result, ok := decodeAnalysisResult(raw)
	if !ok {
		t.Fatal("decodeAnalysisResult rejected an older analysis")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// after stays null on purpose: it means the combined check never ran.
	for _, field := range []string{`"cves":null`, `"signals":null`, `"warnings":null`, `"candidates":null`, `"dependencies":null`} {
		if strings.Contains(string(encoded), field) {
			t.Errorf("encoded result carries %s, want an empty array: %s", field, encoded)
		}
	}
}

func TestDecodeMarksCandidatesThatLeaveTheLine(t *testing.T) {
	raw := json.RawMessage(`{
		"target": {"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},
		"before": [0,0,0,0,0], "after": null, "warnings": [],
		"dependencies": [
			{"name":"foo","current":"0.18.0","vector":[0,0,0,0,0],"cves":[],"candidates":[
				{"version":"0.18.9","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true},
				{"version":"0.19.0","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true}]},
			{"name":"express","current":"4.17.1","vector":[0,0,0,0,0],"cves":[],"candidates":[
				{"version":"4.22.0","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true},
				{"version":"5.0.0","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true}]}
		]
	}`)

	result, ok := decodeAnalysisResult(raw)
	if !ok {
		t.Fatal("decodeAnalysisResult rejected the analysis")
	}
	want := map[string]bool{"foo 0.18.9": false, "foo 0.19.0": true, "express 4.22.0": false, "express 5.0.0": true}
	for _, d := range result.Dependencies {
		for _, c := range d.Candidates {
			key := d.Name + " " + c.Version
			if c.LeavesLine != want[key] {
				t.Errorf("%s leavesLine = %v, want %v", key, c.LeavesLine, want[key])
			}
		}
	}
}

// candidates070 is the candidates.json release 0.7.0 writes for express
// 4.17.1 with a clean 4.21.2 and 5.1.0: no jump, no family, and CVEs
// without the package or the fix Trivy reported.
const candidates070 = `{
  "target": {
    "os": "linux",
    "cpu": "x64",
    "libc": "glibc",
    "node": "22.17.1",
    "pnpmVer": "10.34.5"
  },
  "before": [
    0,
    0,
    1,
    1,
    0
  ],
  "after": null,
  "dependencies": [
    {
      "name": "express",
      "current": "4.17.1",
      "best": "4.21.2",
      "vector": [
        0,
        0,
        1,
        1,
        0
      ],
      "cves": [
        {
          "id": "CVE-2024-29041",
          "severity": "MEDIUM"
        },
        {
          "id": "CVE-2024-43796",
          "severity": "LOW"
        }
      ],
      "candidates": [
        {
          "version": "4.21.2",
          "vector": [
            0,
            0,
            0,
            0,
            0
          ],
          "cves": [],
          "signals": [],
          "key": true,
          "resolved": true,
          "published": "2024-12-05T23:31:13Z"
        },
        {
          "version": "5.1.0",
          "vector": [
            0,
            0,
            0,
            0,
            0
          ],
          "cves": [],
          "signals": [
            {
              "name": "major-jump",
              "evidence": "leaves major version 4",
              "blocking": false
            }
          ],
          "key": true,
          "resolved": true,
          "published": "2025-03-31T14:00:00Z"
        }
      ]
    }
  ],
  "warnings": []
}`

func TestDecodeA070ResultHasNoJumpOrFamily(t *testing.T) {
	result, ok := decodeAnalysisResult(json.RawMessage(candidates070))
	if !ok {
		t.Fatal("decodeAnalysisResult rejected a 0.7.0 analysis")
	}
	if result.Families != nil {
		t.Errorf("Families = %+v, want absent", *result.Families)
	}
	express := result.Dependencies[0]
	if express.Jump != nil || express.Family != nil {
		t.Errorf("Jump, Family = %v, %v, want both absent", express.Jump, express.Family)
	}
	for _, c := range express.Cves {
		if c.Package != nil || c.FixedIn != nil {
			t.Errorf("CVE %s carries package %v and fixedIn %v, want both absent: the fix is unknown", c.Id, c.Package, c.FixedIn)
		}
	}
	marks := map[string]bool{}
	for _, c := range express.Candidates {
		marks[c.Version] = c.LeavesLine
	}
	if marks["4.21.2"] || !marks["5.1.0"] {
		t.Errorf("leavesLine = %v, want 5.1.0 marked and 4.21.2 not", marks)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"families"`, `"jump"`, `"family"`, `"package"`, `"fixedIn"`, `"advisories"`} {
		if strings.Contains(string(encoded), key) {
			t.Errorf("the answer for a 0.7.0 analysis carries %s: %s", key, encoded)
		}
	}
}

func TestDecodeKeepsAdvisories(t *testing.T) {
	raw := json.RawMessage(`{
		"target": {"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},
		"before": [0,1,0,0,0],
		"dependencies": [],
		"warnings": [],
		"advisories": {
			"CVE-2025-58754": {"title":"axios: Axios DoS via lack of data size check","summary":"Axios decodes a data: URI into memory.","published":"2025-09-12T02:15:46Z"},
			"CVE-2025-27152": {"title":"axios: Possible SSRF and Credential Leakage via Absolute URL in axios Requests"}
		}
	}`)
	result, ok := decodeAnalysisResult(raw)
	if !ok {
		t.Fatal("decodeAnalysisResult rejected an analysis with advisories")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{
		`"CVE-2025-58754":{"published":"2025-09-12T02:15:46Z","summary":"Axios decodes a data: URI into memory.","title":"axios: Axios DoS via lack of data size check"}`,
		`"CVE-2025-27152":{"title":"axios: Possible SSRF and Credential Leakage via Absolute URL in axios Requests"}`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the answer = %s, want it to hold %s", encoded, want)
		}
	}
}

// pip070 is a pip-result.json as sealift 0.7.0 wrote it: no advisories,
// and each title as Trivy gave it, before titles were cleaned and bounded.
var pip070 = `{
  "target": {"python":"3.11.2","os":"linux","cpu":"x86_64","glibc":"2.28","uvVer":"0.13.7"},
  "files": ["requirements.txt"],
  "packages": [
    {"name":"jinja2","version":"3.1.2","files":["requirements.txt"],
     "wheel":{"file":"jinja2-3.1.2-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/jinja2-3.1.2-py3-none-any.whl","sha256":"6088930bfe239f0e6710546ab9c19c9ef35e29792895fed6e6e31a023a182a61","size":133101},
     "cves": [
       {"id":"CVE-2024-22195","severity":"MEDIUM","fixedVersions":["3.1.3"],"title":"jinja2: \u001b[0mHTML attribute injection` + strings.Repeat(" when passing user input", 10) + `"}
     ]},
    {"name":"markupsafe","version":"3.0.2","files":[],"cves":[]}
  ],
  "blocking": [],
  "warnings": []
}`

func TestDecodeA070PipResultHasNoAdvisories(t *testing.T) {
	result, ok := decodePipResult(json.RawMessage(pip070))
	if !ok {
		t.Fatal("decodePipResult rejected a 0.7.0 pip analysis")
	}
	if result.Advisories != nil {
		t.Errorf("Advisories = %+v, want absent", *result.Advisories)
	}
	if len(result.Packages) != 2 || len(result.Packages[0].Cves) != 1 {
		t.Fatalf("packages = %+v, want jinja2 with one CVE and markupsafe", result.Packages)
	}
	want := "jinja2: \x1b[0mHTML attribute injection" + strings.Repeat(" when passing user input", 10)
	if got := result.Packages[0].Cves[0].Title; got == nil || *got != want {
		t.Errorf("title = %v, want it as stored: %q", got, want)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(encoded), `"advisories"`) {
		t.Errorf("the answer for a 0.7.0 pip analysis carries advisories: %s", encoded)
	}
	for _, field := range []string{`"target":{`, `"files":["requirements.txt"]`, `"fixedVersions":["3.1.3"]`, `"blocking":[]`, `"warnings":[]`, `"cves":[]`, `"sha256":"6088930b`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("the answer = %s, want it to hold %s as stored", encoded, field)
		}
	}
}

func TestStatusForAnUnreachableReleaseSourceIsBadGateway(t *testing.T) {
	if got := statusFor(fmt.Errorf("wrapped: %w", tools.ErrReleaseSourceUnavailable)); got != http.StatusBadGateway {
		t.Fatalf("statusFor = %d, want %d", got, http.StatusBadGateway)
	}
}

// pipRecorded is a pip-result.json with every field a pip analysis records
// for its review: where each pin is, a yanked release, the wheel's upload
// time, a package with no wheel, and the previous crossing.
var pipRecorded = `{
  "target": {"python":"3.11.2","os":"linux","cpu":"x86_64","glibc":"2.28","uvVer":"0.13.7"},
  "files": ["requirements.txt"],
  "packages": [
    {"name":"docopt","version":"0.6.2","files":["requirements.txt"],"pinnedAt":[{"file":"requirements.txt","line":1}],"cves":[]},
    {"name":"jinja2","version":"3.1.4","files":["requirements.txt"],"pinnedAt":[{"file":"requirements.txt","line":2}],
     "wheel":{"file":"jinja2-3.1.4-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/jinja2-3.1.4-py3-none-any.whl","sha256":"bc5dd2abb727a5319567b7a813e6a2e7318c39f4f487cfe6c89c6f9c7d25197d","size":133271,"uploadedAt":"2024-05-05T23:41:49Z"},
     "cves":[],
     "yanked":{"reason":""},
     "previous":{"version":"3.1.2","cves":[{"id":"CVE-2024-22195","severity":"MEDIUM","fixedVersions":["3.1.3"],"title":"jinja2: HTML attribute injection"}],"majorJump":false}}
  ],
  "blocking": [
    {"name":"docopt","version":"0.6.2","kind":"source-only","detail":"source distribution only","pinnedAt":[{"file":"requirements.txt","line":1}]}
  ],
  "warnings": [],
  "previous": {"projectId":"data-tools-3f9a1c","projectName":"Data tools","exportId":"20261120T101500Z","analysisId":"20261120T100000Z","sealedAt":"2026-11-20T10:15:00Z"},
  "removed": [
    {"name":"six","version":"1.16.0","cves":[{"id":"CVE-2099-0001","severity":"HIGH","fixedVersions":[]}]}
  ]
}`

func TestDecodePipResultAnswersWhatTheAnalysisRecords(t *testing.T) {
	result, ok := decodePipResult(json.RawMessage(pipRecorded))
	if !ok {
		t.Fatal("decodePipResult rejected the analysis")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{
		`"pinnedAt":[{"file":"requirements.txt","line":1}]`,
		`"pinnedAt":[{"file":"requirements.txt","line":2}]`,
		`"uploadedAt":"2024-05-05T23:41:49Z"`,
		`"yanked":{"reason":""}`,
		`"previous":{"cves":[{"fixedVersions":["3.1.3"],"id":"CVE-2024-22195","severity":"MEDIUM","title":"jinja2: HTML attribute injection"}],"majorJump":false,"version":"3.1.2"}`,
		`"previous":{"analysisId":"20261120T100000Z","exportId":"20261120T101500Z","projectId":"data-tools-3f9a1c","projectName":"Data tools","sealedAt":"2026-11-20T10:15:00Z"}`,
		`"removed":[{"cves":[{"fixedVersions":[],"id":"CVE-2099-0001","severity":"HIGH"}],"name":"six","version":"1.16.0"}]`,
		`"detail":"source distribution only","kind":"source-only","name":"docopt","pinnedAt":[{"file":"requirements.txt","line":1}]`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the answer = %s, want it to hold %s", encoded, want)
		}
	}
	if docopt := result.Packages[0]; docopt.Wheel != nil {
		t.Errorf("docopt wheel = %+v, want none", *docopt.Wheel)
	}
}

func TestDecodePipResultAnswersThePythonAFixAndAPinNeed(t *testing.T) {
	raw := strings.Replace(pipRecorded, `"blocking": [`, `"blocking": [
    {"name":"beautifulsoup4","version":"4.14.0","kind":"requires-python","detail":"wheels that need Python >=3.11.5, and the target runs 3.11.2","requiresPython":">=3.11.5","lowestPython":"3.11.5"},`, 1)
	raw = strings.Replace(raw, `"cves":[],
     "yanked"`, `"cves":[{"id":"CVE-2026-0001","severity":"HIGH","fixedVersions":["3.0.2"],
       "noWheelFix":{"version":"3.0.2","publishes":"requires-python","files":["soupsieve-3.0.2-py3-none-any.whl"],"requiresPython":">=3.11.5","lowestPython":"3.11.5"}}],
     "yanked"`, 1)
	result, ok := decodePipResult(json.RawMessage(raw))
	if !ok {
		t.Fatal("decodePipResult rejected the analysis")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{
		`"kind":"requires-python","lowestPython":"3.11.5","name":"beautifulsoup4","requiresPython":"\u003e=3.11.5"`,
		`"noWheelFix":{"files":["soupsieve-3.0.2-py3-none-any.whl"],"lowestPython":"3.11.5","publishes":"requires-python","requiresPython":"\u003e=3.11.5","version":"3.0.2"}`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the answer = %s, want it to hold %s", encoded, want)
		}
	}
}

func TestDecodeA070PipResultAnswersWithoutTheNewFields(t *testing.T) {
	result, ok := decodePipResult(json.RawMessage(pip070))
	if !ok {
		t.Fatal("decodePipResult rejected a 0.7.0 pip analysis")
	}
	if result.Previous != nil || result.Removed != nil {
		t.Errorf("previous = %+v, removed = %+v, want both absent", result.Previous, result.Removed)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"previous"`, `"removed"`, `"pinnedAt"`, `"yanked"`, `"uploadedAt"`} {
		if strings.Contains(string(encoded), key) {
			t.Errorf("the answer for a 0.7.0 pip analysis holds %s, want it absent: %s", key, encoded)
		}
	}
}

func TestDecodePipResultReturnsAPipAnalysisPins(t *testing.T) {
	t.Run("returns a pip analysis's pins", func(t *testing.T) {
		raw := strings.Replace(pipRecorded, `"warnings": [],`, `"warnings": [],
  "pins": [{"name":"jinja2","version":"3.1.4","places":[{"file":"requirements.txt","line":2}],"hashed":true,
    "candidates":[{"version":"3.1.6","uploaded":"2025-03-05","key":true,"analysed":true,"vector":[0,0,0,0,0],"fixes":["CVE-2024-56201"],"hashes":["bc5dd2abb727a5319567b7a813e6a2e7318c39f4f487cfe6c89c6f9c7d25197d"],"missingHashes":1},
      {"version":"3.1.5","blocks":["yanked","too-recent"]}],
    "candidatesLeftOut":2,"proposed":"3.1.6","jump":"4.0.0"}],`, 1)
		result, ok := decodePipResult(json.RawMessage(raw))
		if !ok {
			t.Fatal("decodePipResult rejected the analysis")
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			`"pins":[{"candidates":[{"analysed":true,"fixes":["CVE-2024-56201"],"hashes":["bc5dd2abb727a5319567b7a813e6a2e7318c39f4f487cfe6c89c6f9c7d25197d"],"key":true,"missingHashes":1,"uploaded":"2025-03-05","vector":[0,0,0,0,0],"version":"3.1.6"}`,
			`{"blocks":["yanked","too-recent"],"version":"3.1.5"}`,
			`"candidatesLeftOut":2,"hashed":true,"jump":"4.0.0","name":"jinja2","places":[{"file":"requirements.txt","line":2}],"proposed":"3.1.6","version":"3.1.4"}]`,
		} {
			if !strings.Contains(string(encoded), want) {
				t.Errorf("the answer = %s, want it to hold %s", encoded, want)
			}
		}
		if old, _ := decodePipResult(json.RawMessage(pip070)); old.Pins != nil {
			t.Errorf("a 0.7.0 analysis answers pins %+v, want none", *old.Pins)
		}
	})
}
