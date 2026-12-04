//go:build integration

package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
)

// chalk 4.1.2 asks for supports-color ^7.1.0, which resolves to 7.2.0
// unless a pin holds it. The pin goes through the resolve every step of an
// analysis runs, with the real pnpm of the default target and of the
// newest one a target uses, against the public registry.
func TestAResolveHoldsAPinInTheLockfileWithTheRealPnpm(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not found on PATH: install Node.js to run this test")
	}
	st, project, _ := newAnalysisProject(t, `{"name":"demo","dependencies":{"chalk":"4.1.2"}}`)
	// The tools' volume sets no release age: the newest pnpm a target uses
	// may be younger than the default.
	mgr := tools.NewManager(pinVolume{root: st.Root()}, &http.Client{Timeout: 2 * time.Minute}, slog.Default())
	pin := PinChoice{Name: "supports-color", From: "7.2.0", To: "7.1.0", Reason: "Held to the version before the new publisher."}
	for _, version := range []string{"10.34.5", "11.29.0"} {
		t.Run(version, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			pnpmCJS, err := mgr.EnsurePnpm(ctx, version)
			if err != nil {
				t.Fatalf("EnsurePnpm: %v", err)
			}
			project.Target = store.Target{OS: "linux", CPU: "x64", Libc: "glibc", Node: "22.17.1", PnpmVer: version}
			a := &Analysis{
				Store: st, Project: project, Pins: []PinChoice{pin}, pnpmCJS: pnpmCJS,
				Pnpm:     runner.NewPnpmCLI(filepath.Join(st.Root(), "cache", "pnpm"), "", nil),
				Settings: store.Settings{MinReleaseAgeDays: 14},
			}
			lock, output, err := a.resolve(ctx, buildProbeManifest("chalk", "4.1.2", nil, nil))
			if err != nil {
				t.Fatalf("resolve: %v\noutput:\n%s", err, output)
			}
			pkgs, err := npm.ParseLockfile(bytes.NewReader(lock))
			if err != nil {
				t.Fatalf("ParseLockfile: %v", err)
			}
			var held []string
			for _, p := range pkgs {
				if p.Name == "supports-color" {
					held = append(held, p.Version)
				}
			}
			if len(held) != 1 || held[0] != "7.1.0" {
				t.Errorf("the lockfile holds supports-color at %v, want the pin's 7.1.0 alone", held)
			}
		})
	}
}

type pinVolume struct{ root string }

func (v pinVolume) Root() string             { return v.root }
func (v pinVolume) Settings() store.Settings { return store.Settings{} }
