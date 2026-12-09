package web

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dire-states/filharmony-common/assembly"
	"github.com/dire-states/filharmony-common/testchain"
)

func TestExampleConfigLoads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(testchain.RepoRoot(t), "conf", "web.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "web.toml")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := assembly.LoadFrontend(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Assembly.WdPoSt == nil || cfg.Assembly.WinPoSt == nil || len(cfg.Assembly.Sealers) != 1 || cfg.Assembly.Node == nil {
		t.Fatalf("%+v", cfg.Assembly)
	}
}
