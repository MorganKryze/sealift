package main

import "testing"

func TestRefusalNamesTheImageThatRunsTheRole(t *testing.T) {
	const importerMessage = "sealift: this image runs the import roles; the collection role runs from ghcr.io/morgankryze/sealift"
	exporterMessage := func(command string) string {
		return "sealift: this image runs the collection role; sealift " + command + " runs from ghcr.io/morgankryze/sealift-import"
	}
	tests := []struct {
		name    string
		role    string
		args    []string
		refused bool
		message string
	}{
		{"collection refuses import", "collection", []string{"import", "-settings", "/x"}, true, exporterMessage("import")},
		{"collection refuses import-server", "collection", []string{"import-server"}, true, exporterMessage("import-server")},
		{"collection refuses rollback-list", "collection", []string{"rollback-list", "/data/x.json"}, true, exporterMessage("rollback-list")},
		{"collection runs with no argument", "collection", nil, false, ""},
		{"collection runs with -addr", "collection", []string{"-addr", "0.0.0.0:8080"}, false, ""},
		{"collection runs signing-key", "collection", []string{"signing-key", "regenerate"}, false, ""},
		{"collection runs version", "collection", []string{"version"}, false, ""},
		{"import refuses no argument", "import", nil, true, importerMessage},
		{"import refuses -addr", "import", []string{"-addr", "0.0.0.0:8080"}, true, importerMessage},
		{"import refuses signing-key", "import", []string{"signing-key", "regenerate"}, true, importerMessage},
		{"import refuses an unknown command", "import", []string{"foo"}, true, importerMessage},
		{"import runs import", "import", []string{"import", "-settings", "/x"}, false, ""},
		{"import runs import-server", "import", []string{"import-server"}, false, ""},
		{"import runs rollback-list", "import", []string{"rollback-list", "/data/x.json"}, false, ""},
		{"import runs version", "import", []string{"version"}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message, refused := refusal(tt.role, tt.args)
			if refused != tt.refused || message != tt.message {
				t.Fatalf("refusal(%q, %q) = (%q, %v), want (%q, %v)", tt.role, tt.args, message, refused, tt.message, tt.refused)
			}
		})
	}
}

func TestUnstampedBuildRunsEveryRole(t *testing.T) {
	for _, args := range [][]string{nil, {"-addr", "0.0.0.0:8080"}, {"signing-key", "regenerate"}, {"version"}, {"import"}, {"import-server"}, {"rollback-list"}, {"foo"}} {
		if message, refused := refusal("", args); refused || message != "" {
			t.Errorf("refusal(\"\", %q) = (%q, %v), want no refusal", args, message, refused)
		}
	}
}
