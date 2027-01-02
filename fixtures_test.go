package main

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/flysand-ZR-7/urlbinder/internal/binder"
	"github.com/flysand-ZR-7/urlbinder/internal/extractor"
	"github.com/flysand-ZR-7/urlbinder/internal/filter"
	"github.com/flysand-ZR-7/urlbinder/internal/scope"
	"github.com/flysand-ZR-7/urlbinder/internal/tree"
)

func runFixture(t *testing.T, fixturePath, srcURL, contentType, baseFlag string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", fixturePath))
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", fixturePath, err)
	}
	src, err := url.Parse(srcURL)
	if err != nil {
		t.Fatalf("url.Parse(%s): %v", srcURL, err)
	}
	ext := extractor.Extract(data, contentType, src)
	seen := make(map[string]bool)
	var out []string
	for _, raw := range ext.Paths {
		norm := filter.Normalize(raw)
		if !filter.IsEndpoint(norm) {
			continue
		}
		full := binder.Bind(src, norm, binder.Options{
			BaseURL:   baseFlag,
			DocBase:   ext.DocBase,
			AssetBase: ext.AssetBase,
		})
		if !seen[full] {
			seen[full] = true
			out = append(out, full)
		}
	}
	return out
}

func TestSampleBundleFixtures(t *testing.T) {
	t.Run("ViteBundle", func(t *testing.T) {
		got := runFixture(t, "vite_bundle.js", "https://target.tld/app/assets/index.js", "application/javascript", "")
		want := []string{
			"https://target.tld/app/assets/vendor-9f2a1c.js",
			"https://target.tld/app/assets/styles-88c1.css",
			"https://target.tld/app/assets/logo.svg",
			"https://target.tld/api/trips",
			"https://target.tld/api/v1/trips/{param}",
			"https://target.tld/api/v1/users",
			"https://cdn.target.tld/static/widget.js",
			"https://api.partner.tld/v2/status",
		}
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("Vite fixture missing %q\ngot: %v", w, got)
			}
		}
		for _, bad := range []string{"https://target.tld/application/json", "https://target.tld/America/New_York"} {
			if slices.Contains(got, bad) {
				t.Errorf("Vite fixture leaked noise %q", bad)
			}
		}
	})

	t.Run("WebpackBundle", func(t *testing.T) {
		got := runFixture(t, "webpack_bundle.js", "https://target.tld/static/app/bundle.js", "application/javascript", "")
		want := []string{
			"https://target.tld/static/app/",
			"https://target.tld/static/app/chunks/dashboard.js",
			"https://target.tld/api/v2/billing/{param}/invoices",
			"https://target.tld/static/config/runtime.json",
			"https://target.tld/internal/v1/health",
		}
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("Webpack fixture missing %q\ngot: %v", w, got)
			}
		}
		if slices.Contains(got, "https://target.tld/node_modules/react-dom/client.js") {
			t.Errorf("Webpack fixture leaked node_modules noise")
		}
	})

	t.Run("HTMLWithBaseHref", func(t *testing.T) {
		got := runFixture(t, "index.html", "https://target.tld/index.html", "text/html", "")
		want := []string{
			"https://target.tld/portal/assets/app.css",
			"https://target.tld/portal/assets/index.js",
			"https://target.tld/auth/login?next=/dashboard&mode=sso",
			"https://target.tld/portal/settings/profile",
			"https://target.tld/api/v1/export",
			"https://target.tld/api/v1/session",
		}
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("HTML fixture missing %q\ngot: %v", w, got)
			}
		}
		if slices.Contains(got, "https://target.tld/ignored/comment-path") {
			t.Errorf("HTML fixture leaked commented link")
		}
	})
}

func TestOfflineFileMode(t *testing.T) {
	srcURL := "https://target.tld/app/assets/index.js"
	pol, err := scope.NewPolicy(scope.Config{TargetURLs: []string{srcURL}})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	// Parse Vite bundle from disk offline.
	res, err := runOfflineFile(filepath.Join("testdata", "vite_bundle.js"), srcURL, "", nil, 30<<20, pol, nil)
	if err != nil {
		t.Fatalf("runOfflineFile(disk): %v", err)
	}
	urls := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		urls = append(urls, f.URL)
	}
	for _, want := range []string{
		"https://target.tld/app/assets/vendor-9f2a1c.js",
		"https://target.tld/app/assets/styles-88c1.css",
		"https://target.tld/api/trips",
		"https://target.tld/app/assets/index.js.map",
	} {
		if !slices.Contains(urls, want) {
			t.Errorf("offline file mode missing %q\ngot: %v", want, urls)
		}
	}

	// Parse from stdin ('-') with -origin override for CDN-hosted JS.
	cdnSrc := "https://assets.target.tld/_next/static/chunks/app.js"
	appOrigin, _ := url.Parse("https://target.tld")
	polCDN, err := scope.NewPolicy(scope.Config{TargetURLs: []string{cdnSrc}, ExtraScopeHosts: []string{"target.tld"}})
	if err != nil {
		t.Fatalf("NewPolicy(cdn): %v", err)
	}
	stdinRes, err := runOfflineFile("-", cdnSrc, "", appOrigin, 30<<20, polCDN, strings.NewReader(`fetch("/api/v3/offline-stdin");`))
	if err != nil {
		t.Fatalf("runOfflineFile(stdin): %v", err)
	}
	if len(stdinRes.Findings) != 1 || stdinRes.Findings[0].URL != "https://target.tld/api/v3/offline-stdin" {
		t.Fatalf("unexpected stdin findings: %+v", stdinRes.Findings)
	}
	if len(res.TreeRoots) != 1 || res.TreeRoots[0].Kind != tree.KindOffline {
		t.Fatalf("expected offline TreeRoot, got %+v", res.TreeRoots)
	}
	treeOut := tree.Render(tree.Report{
		Version:      "2.3.0",
		TotalBound:   len(res.Findings),
		TotalCrawled: res.TotalCrawled,
		Roots:        res.TreeRoots,
	}, nil)
	if !strings.Contains(treeOut, "[depth 0 | offline]") || !strings.Contains(treeOut, "/api/trips -> https://target.tld/api/trips") {
		t.Errorf("unexpected offline tree output:\n%s", treeOut)
	}
}

func TestParseCLITreeFlagErgonomics(t *testing.T) {
	// Bare -tree before -o must NOT swallow -o as the tree filename.
	cfg, _, err := parseCLI([]string{"-l", "sub.txt", "-d", "2", "-sourcemaps", "-robots", "-tree", "-o", "urlbinder.txt"}, io.Discard)
	if err != nil {
		t.Fatalf("parseCLI(bare -tree before -o): %v", err)
	}
	if cfg.list != "sub.txt" || cfg.depth != 2 || !cfg.sourceMaps || !cfg.robots {
		t.Errorf("unexpected parsed flags: %+v", cfg)
	}
	if cfg.outFile != "urlbinder.txt" {
		t.Errorf("outFile = %q, want urlbinder.txt", cfg.outFile)
	}
	if cfg.treeFile != "" || cfg.noTree {
		t.Errorf("expected auto tree enabled (treeFile=%q, noTree=%v)", cfg.treeFile, cfg.noTree)
	}

	// Explicit -tree <file> still sets custom path.
	cfgCustom, _, err := parseCLI([]string{"-l", "sub.txt", "-tree", "custom.tree.log", "-o", "urlbinder.txt"}, io.Discard)
	if err != nil {
		t.Fatalf("parseCLI(-tree custom.tree.log): %v", err)
	}
	if cfgCustom.treeFile != "custom.tree.log" || cfgCustom.outFile != "urlbinder.txt" {
		t.Errorf("got treeFile=%q outFile=%q, want custom.tree.log / urlbinder.txt", cfgCustom.treeFile, cfgCustom.outFile)
	}

	// Bare -tree at end of command works cleanly.
	cfgEnd, _, err := parseCLI([]string{"-l", "sub.txt", "-o", "urlbinder.txt", "-tree"}, io.Discard)
	if err != nil {
		t.Fatalf("parseCLI(trailing -tree): %v", err)
	}
	if cfgEnd.treeFile != "" || cfgEnd.noTree || cfgEnd.outFile != "urlbinder.txt" {
		t.Errorf("unexpected trailing -tree state: treeFile=%q noTree=%v outFile=%q", cfgEnd.treeFile, cfgEnd.noTree, cfgEnd.outFile)
	}

	// Missing -o filename (followed by another flag) must fail fast instead of writing file named "-v".
	if _, _, err := parseCLI([]string{"-l", "sub.txt", "-o", "-v"}, io.Discard); err == nil {
		t.Errorf("expected error when -o is given another flag as filename")
	}

	// Unexpected stray positional arguments must fail fast.
	if _, _, err := parseCLI([]string{"-l", "sub.txt", "stray.txt"}, io.Discard); err == nil {
		t.Errorf("expected error on unexpected positional argument")
	}
}
