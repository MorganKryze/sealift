//go:build integration

package jobs

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/archive"
)

// python311 finds a Python 3.11 on PATH, else one uv already installed.
func python311(t *testing.T) string {
	t.Helper()
	if python, err := exec.LookPath("python3.11"); err == nil {
		return python
	}
	if uv, err := exec.LookPath("uv"); err == nil {
		cmd := exec.Command(uv, "python", "find", "3.11")
		cmd.Env = append(os.Environ(), "UV_PYTHON_DOWNLOADS=never")
		if out, err := cmd.Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	// CI installs Python 3.11 on purpose, so a missing one there is a broken setup.
	if os.Getenv("CI") != "" {
		t.Fatal("no Python 3.11 on PATH or installed by uv, and CI is set")
	}
	t.Skip("no Python 3.11 on PATH or installed by uv; skipping the pip install test")
	return ""
}

// unpackWheels writes every wheel of a sealed pip archive into dir.
func unpackWheels(t *testing.T, archivePath, dir string) {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".whl") {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(h.Name)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// pipInstall runs pip on Python 3.11 with --require-hashes from the
// wheels directory alone, into a fresh target, and returns the target and
// pip's output.
func pipInstall(t *testing.T, python, wheels, requirements string) (string, []byte, error) {
	t.Helper()
	target := t.TempDir()
	cmd := exec.Command(python, "-m", "pip", "install", "--isolated", "--disable-pip-version-check", "--no-cache-dir",
		"--require-hashes", "--no-index", "--find-links", wheels, "--target", target, "-r", requirements)
	out, err := cmd.CombinedOutput()
	return target, out, err
}

// A sealed set's signed requirements files install with pip's
// --require-hashes from the archive's wheels and nothing else, while the
// files as the project wrote them do not.
func TestPipExportSignedFilesInstallWithRequireHashesFromTheArchive(t *testing.T) {
	python := python311(t)
	for _, tc := range []struct {
		name string
		keep map[string]string
		sel  map[string][]string
	}{
		{"the proposal", nil, theProposal},
		{"a kept set", map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"}, map[string][]string{"attrs": {"23.1.0"}, "zipp": {"3.19.2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHashedSelectionFixture(t)
			if tc.keep != nil {
				f.resolve(t, tc.keep)
			}
			e, err := f.chosenExport(t, tc.sel)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := sealedRequirements(t, e)
			if len(m.Requirements) == 0 {
				t.Fatal("the manifest signs no requirements file")
			}
			wheels := t.TempDir()
			unpackWheels(t, filepath.Join(e.Dir, archive.PipArchiveFile), wheels)
			files := t.TempDir()
			for _, r := range m.Requirements {
				path := filepath.Join(files, r.Name)
				if err := os.WriteFile(path, []byte(r.Text), 0o600); err != nil {
					t.Fatal(err)
				}
				target, out, err := pipInstall(t, python, wheels, path)
				if err != nil {
					t.Fatalf("pip install -r the signed %s: %v\n%s", r.Name, err, out)
				}
				for _, p := range e.Analysis.Result.Packages {
					if _, err := os.Stat(filepath.Join(target, p.Name+"-"+p.Version+".dist-info")); err != nil {
						t.Errorf("pip did not install %s %s from the signed %s: %v\n%s", p.Name, p.Version, r.Name, err, out)
					}
				}
			}
			original := filepath.Join(e.Analysis.Dir, "requirements", "requirements.txt")
			if _, out, err := pipInstall(t, python, wheels, original); err == nil {
				t.Errorf("pip installed the file as written from the archive's wheels, want a failure: the archive ships another set\n%s", out)
			}
		})
	}
}
