package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flysand-ZR-7/urlbinder/internal/filter"
	"github.com/flysand-ZR-7/urlbinder/internal/output"
	"github.com/flysand-ZR-7/urlbinder/internal/scope"
	"github.com/flysand-ZR-7/urlbinder/internal/tree"
)

func TestEndToEndViteCrawlSourceMapsRobotsProbeAndOOSBlock(t *testing.T) {
	var oosHits atomic.Int32
	oosServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oosHits.Add(1)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `const leaked = "/should-never-be-seen";`)
	}))
	defer oosServer.Close()

	var authLeaked atomic.Bool
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "sid=valid-session" {
			authLeaked.Store(true)
		}
		switch r.URL.Path {
		case "/index.html":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><base href="/app/"></head><body><script src="assets/index.js"></script></body></html>`)
		case "/app/assets/index.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `
				import "./chunk.js";
				const css = "assets/x.css";
				const ep1 = "/api/" + "v1/" + "trips";
				const ep2 = "api/v1/users";
				const ep3 = `+"`/api/v1/orders/${id}`"+`;
				const ext = "%s/external-api";
				const tmplJS = "/app/assets/" + name + ".js";
				//# sourceMappingURL=index.js.map
			`, oosServer.URL)
		case "/app/assets/chunk.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `export const secret = "/api/v2/admin/export";`)
		case "/app/assets/index.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["src/hidden.ts"],"sourcesContent":["const m = '/internal/metrics';"]}`)
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "Disallow: /hidden-panel\nSitemap: %s/sitemap.xml\n", target.URL)
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<urlset><url><loc>%s/docs/openapi.json</loc></url></urlset>`, target.URL)
		case "/redir-oos":
			http.Redirect(w, r, oosServer.URL+"/redirected", http.StatusFound)
		case "/api/v1/trips":
			// Simulate server that rejects HEAD with 405 to test GET fallback.
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"ok":true}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer target.Close()

	pol, err := scope.NewPolicy(scope.Config{
		TargetURLs: []string{target.URL + "/index.html", target.URL + "/redir-oos"},
		RawHeaders: []string{"Cookie: sid=valid-session"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	cr, err := New(Config{
		Policy:     pol,
		Depth:      2,
		Threads:    4,
		RateLimit:  100,
		Timeout:    5 * time.Second,
		SourceMaps: true,
		Robots:     true,
		Probe:      true,
		Silent:     true,
	})
	if err != nil {
		t.Fatalf("crawler.New: %v", err)
	}
	defer cr.Close()

	res := cr.Run(context.Background(), []string{target.URL + "/index.html", target.URL + "/redir-oos"})

	// 1. Out-of-scope server MUST have received ZERO requests (neither from redirect nor from -probe).
	if hits := oosHits.Load(); hits != 0 {
		t.Fatalf("out-of-scope server received %d requests, want 0", hits)
	}
	// 2. Host-bound session cookie MUST have been attached to every in-scope request.
	if authLeaked.Load() {
		t.Fatalf("expected Cookie header on all in-scope requests")
	}

	// 3. Collect bound URLs and verify deterministic sorted output.
	_, sorted := output.FilterAndSort(res.RawPaths, res.Findings, output.Options{})
	urls := make([]string, 0, len(sorted))
	statusByURL := make(map[string]int)
	catByURL := make(map[string]filter.Category)
	for _, f := range sorted {
		urls = append(urls, f.URL)
		statusByURL[f.URL] = f.Status
		catByURL[f.URL] = f.Category
	}

	wantURLs := []string{
		target.URL + "/app/assets/index.js",
		target.URL + "/app/assets/chunk.js",
		target.URL + "/app/assets/x.css",
		target.URL + "/api/v1/trips",
		target.URL + "/api/v1/users",
		target.URL + "/api/v1/orders/{param}",
		target.URL + "/api/v2/admin/export",
		target.URL + "/app/assets/index.js.map",
		target.URL + "/internal/metrics",
		target.URL + "/hidden-panel",
		target.URL + "/docs/openapi.json",
		oosServer.URL + "/external-api",
	}
	for _, w := range wantURLs {
		if !slices.Contains(urls, w) {
			t.Errorf("missing expected URL %q\ngot: %v", w, urls)
		}
	}

	// 4. Verify HEAD->GET fallback probe returned 200 for /api/v1/trips.
	if st := statusByURL[target.URL+"/api/v1/trips"]; st != 200 {
		t.Errorf("probe status for /api/v1/trips = %d, want 200", st)
	}
	// 5. Verify template URL was NOT probed (status == 0) and OOS URL was NOT probed.
	if st := statusByURL[target.URL+"/api/v1/orders/{param}"]; st != 0 {
		t.Errorf("template URL should not be probed, got status %d", st)
	}
	if st := statusByURL[oosServer.URL+"/external-api"]; st != 0 {
		t.Errorf("OOS URL should not be probed, got status %d", st)
	}
	// 6. Verify category tagging.
	if got := catByURL[target.URL+"/app/assets/index.js.map"]; got != filter.CategorySourceMap {
		t.Errorf("category for .map = %q, want sourcemap", got)
	}

	// 7. Verify hierarchical discovery tree & depth tracking.
	if res.DepthReached != 2 {
		t.Errorf("DepthReached = %d, want 2", res.DepthReached)
	}
	if len(res.TreeRoots) == 0 {
		t.Fatalf("expected non-empty TreeRoots")
	}
	renderedTree := tree.Render(tree.Report{
		Version:      "2.3.0",
		MaxDepth:     2,
		DepthReached: res.DepthReached,
		TotalBound:   len(res.Findings),
		TotalCrawled: res.TotalCrawled,
		Roots:        res.TreeRoots,
	}, nil)
	for _, want := range []string{
		"[depth 0] " + target.URL + "/index.html",
		"[depth 1] assets/index.js -> " + target.URL + "/app/assets/index.js",
		"[depth 2] ./chunk.js -> " + target.URL + "/app/assets/chunk.js",
		"/api/v2/admin/export -> " + target.URL + "/api/v2/admin/export",
		"[depth 1 | sourcemap] index.js.map -> " + target.URL + "/app/assets/index.js.map",
		"[aux | robots.txt] " + target.URL + "/robots.txt",
		"[aux | sitemap]",
		"[ERROR:",
	} {
		if !strings.Contains(renderedTree, want) {
			t.Errorf("E2E tree missing %q\n---TREE---\n%s", want, renderedTree)
		}
	}
}

func TestCrawlerInScopeKeywordsSkipsNonMatchingSeeds(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `fetch("/api/v1/never-fetched");`)
	}))
	defer srv.Close()

	// Keyword "groww" does not match 127.0.0.1, so ZERO HTTP requests must be sent.
	pol, err := scope.NewPolicy(scope.Config{
		TargetURLs:    []string{srv.URL + "/groww/app.js"},
		ScopeKeywords: []string{"groww"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	cr, err := New(Config{
		Policy:  pol,
		Depth:   1,
		Threads: 2,
		Silent:  true,
	})
	if err != nil {
		t.Fatalf("crawler.New: %v", err)
	}
	defer cr.Close()

	res := cr.Run(context.Background(), []string{srv.URL + "/groww/app.js"})
	if got := hits.Load(); got != 0 {
		t.Fatalf("server received %d requests despite not matching --inscope keyword, want 0", got)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings when all seeds are out of keyword scope, got %d", len(res.Findings))
	}
}
