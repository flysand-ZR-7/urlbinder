package extractor

import (
	"encoding/base64"
	"net/url"
	"slices"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

func TestExtractHTMLBaseAndAttrs(t *testing.T) {
	// Include UTF-8 BOM, <base href>, unquoted attr, &amp; entity, srcset, meta refresh, inline script, and JSON script.
	body := "\xef\xbb\xbf<!doctype html><html><head>" +
		`<base href="/v2/portal/">` +
		`<meta http-equiv="refresh" content="0; url=/auth/sso">` +
		`<link rel="modulepreload" href="assets/main.js">` +
		`</head><body>` +
		`<!-- <a href="/commented/out">skip</a> -->` +
		`<a href="/search?a=1&amp;b=2">Search</a>` +
		`<img src=/img/hero.png srcset="/img/hero-1x.png 1x, /img/hero-2x.png 2x">` +
		`<button data-api="/api/v2/export">Export</button>` +
		`<script id="__NEXT_DATA__" type="application/json">{"endpoint":"/api/v2/next-data"}</script>` +
		`<script>fetch("/api/" + "v2/inline");</script>` +
		`</body></html>`

	src := mustURL(t, "https://target.tld/index.html")
	res := Extract([]byte(body), "text/html; charset=utf-8", src)

	if res.DocBase == nil || res.DocBase.String() != "https://target.tld/v2/portal/" {
		t.Fatalf("DocBase = %v, want https://target.tld/v2/portal/", res.DocBase)
	}

	want := []string{
		"/auth/sso",
		"assets/main.js",
		"/search?a=1&b=2",
		"/img/hero.png",
		"/img/hero-1x.png",
		"/img/hero-2x.png",
		"/api/v2/export",
		"/api/v2/next-data",
		"/api/v2/inline",
	}
	for _, w := range want {
		if !slices.Contains(res.Paths, w) {
			t.Errorf("missing %q in HTML paths: %v", w, res.Paths)
		}
	}
	if slices.Contains(res.Paths, "/commented/out") {
		t.Errorf("commented HTML link should be ignored: %v", res.Paths)
	}
}

func TestExtractSourceMapAndInlineDataMap(t *testing.T) {
	smJSON := `{"version":3,"sources":["webpack:///src/pages/admin.ts","webpack:///node_modules/react/index.js"],"sourcesContent":["export const ep = '/api/internal/audit';","export const x = '/ignored';"]}`
	res := Extract([]byte(smJSON), "application/json", mustURL(t, "https://target.tld/app.js.map"))

	if !slices.Contains(res.Paths, "src/pages/admin.ts") {
		t.Errorf("expected cleaned source path, got %v", res.Paths)
	}
	if !slices.Contains(res.Paths, "/api/internal/audit") {
		t.Errorf("expected endpoint from sourcesContent, got %v", res.Paths)
	}

	// Test inline base64 data: sourceMappingURL inside JS.
	b64 := base64.StdEncoding.EncodeToString([]byte(smJSON))
	js := `console.log("/api/public");` + "\n//# sourceMappingURL=data:application/json;base64," + b64
	jsRes := Extract([]byte(js), "application/javascript", mustURL(t, "https://target.tld/app.js"))
	if !slices.Contains(jsRes.Paths, "/api/internal/audit") {
		t.Errorf("expected endpoint decoded from inline base64 sourcemap, got %v", jsRes.Paths)
	}
}

func TestExtractRobotsAndSitemap(t *testing.T) {
	robots := `
User-agent: *
Disallow: /admin/panel # internal
Allow: /api/public/*
Disallow: /
Sitemap: https://target.tld/sitemap.xml
`
	rRes := Extract([]byte(robots), "text/plain", mustURL(t, "https://target.tld/robots.txt"))
	for _, w := range []string{"/admin/panel", "/api/public/", "https://target.tld/sitemap.xml"} {
		if !slices.Contains(rRes.Paths, w) {
			t.Errorf("robots missing %q in %v", w, rRes.Paths)
		}
	}
	if !slices.Contains(rRes.Sitemaps, "https://target.tld/sitemap.xml") {
		t.Errorf("robots missing sitemap: %v", rRes.Sitemaps)
	}

	smXML := `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://target.tld/sitemap-api.xml</loc></sitemap>
</sitemapindex>`
	sRes := Extract([]byte(smXML), "application/xml", mustURL(t, "https://target.tld/sitemap.xml"))
	if !slices.Contains(sRes.Sitemaps, "https://target.tld/sitemap-api.xml") {
		t.Errorf("sitemapindex missing child sitemap: %v", sRes.Sitemaps)
	}
}
