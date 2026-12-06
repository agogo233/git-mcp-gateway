package mcpapi

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseGitmodules(t *testing.T) {
	data := []byte(`[submodule "libs/common"]
	path = libs/common
	url = git@github.com:org/common.git
[submodule "libs/evil"]
	path = libs/evil
	url = git@github.com:org/evil.git
	update = !rm -rf /
`)
	subs := parseGitmodules(data)
	if len(subs) != 2 {
		t.Fatalf("expected 2 submodules, got %d", len(subs))
	}
	if subs[0].Name != "libs/common" || subs[0].Path != "libs/common" || subs[0].URL != "git@github.com:org/common.git" {
		t.Fatalf("unexpected first submodule: %+v", subs[0])
	}
	if subs[1].Update != "!rm -rf /" {
		t.Fatalf("update field not parsed: %+v", subs[1])
	}
}

// TestValidateSubmodules confirms that a .gitmodules pointing at a foreign
// host, an ext-protocol or a custom update command is refused before git ever
// runs, while a same-host submodule passes.
func TestValidateSubmodules(t *testing.T) {
	srv, _ := newTestServer(t)
	root := srv.Store.Get().WorkspaceRoot
	repoRel := "acme/repo"
	gitmodules := filepath.Join(root, "acme", "repo", ".gitmodules")
	if err := os.MkdirAll(filepath.Dir(gitmodules), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"same-host", "[submodule \"lib\"]\npath = lib\nurl = git@github.com:acme/lib.git\n", false},
		{"foreign-host", "[submodule \"lib\"]\npath = lib\nurl = git@gitlab.com:acme/lib.git\n", true},
		{"ext-protocol", "[submodule \"lib\"]\npath = lib\nurl = ext::sh -c evil\n", true},
		{"custom-update", "[submodule \"lib\"]\npath = lib\nurl = git@github.com:acme/lib.git\nupdate = !rm -rf /\n", true},
		{"path-traversal", "[submodule \"lib\"]\npath = ../../etc\nurl = git@github.com:acme/lib.git\n", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(gitmodules, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			err := srv.validateSubmodules(repoRel)
			if c.wantErr && err == nil {
				t.Fatalf("expected %s submodule to be rejected", c.name)
			}
			if !c.wantErr && err != nil {
				t.Fatalf("expected %s submodule to pass, got %v", c.name, err)
			}
		})
	}
}
