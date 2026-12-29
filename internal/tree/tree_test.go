package tree

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flysand-ZR-7/urlbinder/internal/filter"
)

func TestRenderMultiDepthAndAuxTree(t *testing.T) {
	chunkNode := &Node{
		ID:      "https://target.tld/app/assets/chunk.js",
		Display: "https://target.tld/app/assets/chunk.js",
		RawRef:  "./chunk.js",
		Kind:    KindJS,
		Depth:   2,
		Entries: []Entry{
			{RawPath: "/api/v2/admin/export", BoundURL: "https://target.tld/api/v2/admin/export", Category: filter.CategoryAPI, InScope: true, Status: 200},
		},
	}
	mapNode := &Node{
		ID:      "https://target.tld/app/assets/index.js.map",
		Display: "https://target.tld/app/assets/index.js.map",
		RawRef:  "index.js.map",
		Kind:    KindSourceMap,
		Depth:   1,
		Entries: []Entry{
			{RawPath: "/internal/metrics", BoundURL: "https://target.tld/internal/metrics", Category: filter.CategoryAPI, InScope: true},
		},
	}
	indexJS := &Node{
		ID:       "https://target.tld/app/assets/index.js",
		Display:  "https://target.tld/app/assets/index.js",
		RawRef:   "assets/index.js",
		Kind:     KindJS,
		Depth:    1,
		Children: []*Node{chunkNode, mapNode},
		Entries: []Entry{
			{RawPath: "./chunk.js", BoundURL: "https://target.tld/app/assets/chunk.js", Category: filter.CategoryJS, InScope: true},
			{RawPath: "index.js.map", BoundURL: "https://target.tld/app/assets/index.js.map", Category: filter.CategorySourceMap, InScope: true},
			{RawPath: "api/v1/users", BoundURL: "https://target.tld/api/v1/users", Category: filter.CategoryAPI, InScope: true, Status: 200},
			{RawPath: "https://partner.tld/ext", BoundURL: "https://partner.tld/ext", Category: filter.CategoryURL, InScope: false},
		},
	}
	root := &Node{
		ID:       "https://target.tld/index.html",
		Display:  "https://target.tld/index.html",
		Kind:     KindSeed,
		Depth:    0,
		DocBase:  "https://target.tld/app/",
		Children: []*Node{indexJS},
		Entries: []Entry{
			{RawPath: "assets/index.js", BoundURL: "https://target.tld/app/assets/index.js", Category: filter.CategoryJS, InScope: true},
		},
	}
	errRoot := &Node{
		ID:      "https://target.tld/redir-oos",
		Display: "https://target.tld/redir-oos",
		Kind:    KindSeed,
		Depth:   0,
		Error:   "blocked out-of-scope redirect",
	}

	rep := Report{
		Version:      "2.3.0",
		GeneratedAt:  time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC),
		InputDesc:    "-u https://target.tld/index.html",
		ScopeHosts:   []string{"target.tld"},
		MaxDepth:     2,
		DepthReached: 2,
		TotalBound:   5,
		TotalCrawled: 5,
		Roots:        []*Node{root, errRoot},
	}

	rendered := Render(rep, nil)

	checks := []string{
		"urlbinder v2.3.0 — Discovery Tree Log",
		"Depth     : max=2 | reached=2",
		`[depth 0] https://target.tld/index.html (<base href="https://target.tld/app/">)`,
		"[depth 1] assets/index.js -> https://target.tld/app/assets/index.js",
		"[depth 2] ./chunk.js -> https://target.tld/app/assets/chunk.js",
		"/api/v2/admin/export -> https://target.tld/api/v2/admin/export  [200]",
		"[depth 1 | sourcemap] index.js.map -> https://target.tld/app/assets/index.js.map",
		"/internal/metrics -> https://target.tld/internal/metrics",
		"https://partner.tld/ext  [OOS]",
		"[ERROR: blocked out-of-scope redirect]",
	}
	for _, want := range checks {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered tree missing %q\n---TREE---\n%s", want, rendered)
		}
	}

	// Verify WriteFile writes cleanly.
	tmp := filepath.Join(t.TempDir(), "out.tree.log")
	if err := WriteFile(tmp, rep, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	disk, err := os.ReadFile(tmp)
	if err != nil || string(disk) != rendered {
		t.Fatalf("disk tree mismatch: err=%v", err)
	}
}

func TestRenderCycleSafe(t *testing.T) {
	a := &Node{ID: "https://t/a.js", Display: "https://t/a.js", Kind: KindSeed, Depth: 0}
	b := &Node{ID: "https://t/b.js", Display: "https://t/b.js", Kind: KindJS, Depth: 1}
	a.Children = []*Node{b}
	b.Children = []*Node{a} // cycle back to root

	out := Render(Report{Version: "2.3.0", Roots: []*Node{a}}, nil)
	if !strings.Contains(out, "[already expanded above]") {
		t.Fatalf("expected cycle protection annotation, got:\n%s", out)
	}
}

func TestDefaultFilename(t *testing.T) {
	ts := time.Date(2026, 12, 29, 20, 55, 10, 0, time.UTC)

	if got, want := DefaultFilename("collection.txt", "groww.in", ts), "collection.tree.log"; got != want {
		t.Errorf("with -o: got %q, want %q", got, want)
	}
	if got, want := DefaultFilename("", "assets-netstorage.groww.in", ts), "urlbinder_assets-netstorage.groww.in_20261229-205510.tree.log"; got != want {
		t.Errorf("auto host: got %q, want %q", got, want)
	}
	if got, want := DefaultFilename("", "127.0.0.1:8080", ts), "urlbinder_127.0.0.1_8080_20261229-205510.tree.log"; got != want {
		t.Errorf("sanitized host: got %q, want %q", got, want)
	}
}
