package binder

import (
	"net/url"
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

func TestBindPDFRules(t *testing.T) {
	src := mustURL(t, "https://target.tld/app/assets/index.js")
	cases := []struct {
		raw  string
		opts Options
		want string
	}{
		{"assets/x.css", Options{}, "https://target.tld/app/assets/x.css"},
		{"./chunk.js", Options{}, "https://target.tld/app/assets/chunk.js"},
		{"chunk.js", Options{}, "https://target.tld/app/assets/chunk.js"},
		{"/api/trips", Options{}, "https://target.tld/api/trips"},
		{"api/v1/users", Options{}, "https://target.tld/api/v1/users"},
		{"api/v1/users", Options{BaseURL: "https://api.target.tld/gateway"}, "https://api.target.tld/gateway/api/v1/users"},
		{"//cdn.host/x.js", Options{}, "https://cdn.host/x.js"},
		{"https://api.host/v1", Options{}, "https://api.host/v1"},
	}
	for _, tc := range cases {
		if got := Bind(src, tc.raw, tc.opts); got != tc.want {
			t.Errorf("Bind(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestBindEdgeCases(t *testing.T) {
	src := mustURL(t, "https://TARGET.TLD:443/app/assets/index.js")

	// Query string containing '/' must NOT break bare filename sibling binding.
	if got, want := Bind(src, "chunk.js?redirect=/home", Options{}), "https://target.tld/app/assets/chunk.js?redirect=/home"; got != want {
		t.Errorf("bare filename with slash in query: got %q, want %q", got, want)
	}

	// Relative ./ with {param} must NOT percent-encode {param}.
	if got, want := Bind(src, "./users/{param}/profile", Options{}), "https://target.tld/app/assets/users/{param}/profile"; got != want {
		t.Errorf("./ with {param}: got %q, want %q", got, want)
	}

	// Parent ../ traversal cleans cleanly.
	if got, want := Bind(src, "../config.json", Options{}), "https://target.tld/app/config.json"; got != want {
		t.Errorf("../ traversal: got %q, want %q", got, want)
	}

	// Fragment containing '://' must NOT be mistaken for a full URL.
	if got, want := Bind(src, "page.html#https://evil.tld", Options{}), "https://target.tld/app/assets/page.html#https://evil.tld"; got != want {
		t.Errorf("fragment with ://: got %q, want %q", got, want)
	}

	// HTML <base href> resolution.
	docBase := mustURL(t, "https://target.tld/v2/portal/")
	htmlSrc := mustURL(t, "https://target.tld/index.html")
	if got, want := Bind(htmlSrc, "api/users", Options{DocBase: docBase}), "https://target.tld/v2/portal/api/users"; got != want {
		t.Errorf("<base href> relative path: got %q, want %q", got, want)
	}
	if got, want := Bind(htmlSrc, "app.js", Options{DocBase: docBase}), "https://target.tld/v2/portal/app.js"; got != want {
		t.Errorf("<base href> bare filename: got %q, want %q", got, want)
	}
}

func TestBindCDNOriginAndDetection(t *testing.T) {
	cdnSrc := mustURL(t, "https://assets-netstorage.groww.in/_next/static/chunks/main.js")
	appOrigin := mustURL(t, "https://groww.in")

	// App/API routes bind to -origin https://groww.in
	if got, want := Bind(cdnSrc, "/api/v1/login/user", Options{Origin: appOrigin}), "https://groww.in/api/v1/login/user"; got != want {
		t.Errorf("CDN root-relative API: got %q, want %q", got, want)
	}
	if got, want := Bind(cdnSrc, "bff/stocks/gql/bonds", Options{Origin: appOrigin}), "https://groww.in/bff/stocks/gql/bonds"; got != want {
		t.Errorf("CDN relative API: got %q, want %q", got, want)
	}
	// Static CDN chunks stay on the CDN host so -d JS crawling continues working.
	if got, want := Bind(cdnSrc, "/_next/static/chunks/vendor.js", Options{Origin: appOrigin}), "https://assets-netstorage.groww.in/_next/static/chunks/vendor.js"; got != want {
		t.Errorf("CDN static chunk: got %q, want %q", got, want)
	}
	if got, want := Bind(cdnSrc, "./chunk.js", Options{Origin: appOrigin}), "https://assets-netstorage.groww.in/_next/static/chunks/chunk.js"; got != want {
		t.Errorf("CDN sibling chunk: got %q, want %q", got, want)
	}

	if !LooksLikeCDNHost("assets-netstorage.groww.in") || !LooksLikeCDNHost("cdn.example.com") {
		t.Errorf("expected CDN hosts to be detected")
	}
	if LooksLikeCDNHost("groww.in") || LooksLikeCDNHost("api.example.com") {
		t.Errorf("expected non-CDN hosts not to be flagged")
	}
	if got := SuggestAppOrigin("https", "assets-netstorage.groww.in"); got != "https://groww.in" {
		t.Errorf("SuggestAppOrigin = %q, want https://groww.in", got)
	}
}
