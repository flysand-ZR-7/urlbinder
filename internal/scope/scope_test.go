package scope

import (
	"errors"
	"net/http"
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

func TestInScopeNormalizationAndSubdomains(t *testing.T) {
	pol, err := NewPolicy(Config{
		TargetURLs: []string{"https://Target.TLD:443/app.js"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	if !pol.InScope(mustURL(t, "https://target.tld/other.js")) {
		t.Error("expected normalized host to be in scope")
	}
	if pol.InScope(mustURL(t, "https://api.target.tld/other.js")) {
		t.Error("subdomain should be out of scope unless AllowSubdomains is true")
	}
	if pol.InScope(mustURL(t, "https://evil.tld/x.js")) {
		t.Error("foreign host should be out of scope")
	}

	polSubs, err := NewPolicy(Config{
		TargetURLs:      []string{"https://target.tld/app.js"},
		AllowSubdomains: true,
	})
	if err != nil {
		t.Fatalf("NewPolicy(subs): %v", err)
	}
	if !polSubs.InScope(mustURL(t, "https://api.target.tld/v1")) {
		t.Error("expected subdomain to be in scope with AllowSubdomains")
	}
	if polSubs.InScope(mustURL(t, "https://nottarget.tld/v1")) {
		t.Error("suffix mismatch host should NOT be in scope")
	}
}

func TestCheckRedirectBlocksOutOfScope(t *testing.T) {
	pol, err := NewPolicy(Config{
		TargetURLs: []string{"https://target.tld/app.js"},
		RawHeaders: []string{"Cookie: sid=secret123"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	origReq, _ := http.NewRequest("GET", "https://target.tld/app.js", nil)
	pol.ApplyHeaders(origReq)

	oosReq, _ := http.NewRequest("GET", "https://evil.tld/steal", nil)
	oosReq.Header = origReq.Header.Clone()

	err = pol.CheckRedirect(oosReq, []*http.Request{origReq})
	if !errors.Is(err, ErrOutOfScopeRedirect) {
		t.Fatalf("expected ErrOutOfScopeRedirect, got %v", err)
	}
}

func TestHeaderBindingPreventsCrossHostLeak(t *testing.T) {
	// Multiple hosts with sensitive plain -H MUST fail unless scoped.
	_, err := NewPolicy(Config{
		TargetURLs: []string{"https://a.target.tld/1.js", "https://b.other.tld/2.js"},
		RawHeaders: []string{"Authorization: Bearer secret"},
	})
	if err == nil {
		t.Fatal("expected error when sending sensitive header to multiple distinct hosts without binding")
	}

	// Host-bound syntax "host|Header: Value" works and only sends to matching host.
	pol, err := NewPolicy(Config{
		TargetURLs: []string{"https://a.target.tld/1.js", "https://b.other.tld/2.js"},
		RawHeaders: []string{
			"a.target.tld|Authorization: Bearer secretA",
			"*.other.tld|Cookie: sid=B",
			"X-Trace: 1",
		},
	})
	if err != nil {
		t.Fatalf("NewPolicy host-bound: %v", err)
	}

	reqA, _ := http.NewRequest("GET", "https://a.target.tld/1.js", nil)
	pol.ApplyHeaders(reqA)
	if got := reqA.Header.Get("Authorization"); got != "Bearer secretA" {
		t.Errorf("host A Authorization = %q, want Bearer secretA", got)
	}
	if got := reqA.Header.Get("Cookie"); got != "" {
		t.Errorf("host A should not receive host B Cookie, got %q", got)
	}

	reqB, _ := http.NewRequest("GET", "https://b.other.tld/2.js", nil)
	pol.ApplyHeaders(reqB)
	if got := reqB.Header.Get("Authorization"); got != "" {
		t.Errorf("host B should not receive host A Authorization, got %q", got)
	}
	if got := reqB.Header.Get("Cookie"); got != "sid=B" {
		t.Errorf("host B Cookie = %q, want sid=B", got)
	}

	// Cross-host redirect (when allowed) strips unauthorized headers.
	polOOS, err := NewPolicy(Config{
		TargetURLs:        []string{"https://a.target.tld/1.js"},
		RawHeaders:        []string{"Cookie: sid=onlyA"},
		AllowOOSRedirects: true,
	})
	if err != nil {
		t.Fatalf("NewPolicy OOS: %v", err)
	}
	redirReq, _ := http.NewRequest("GET", "https://other.tld/landing", nil)
	redirReq.Header.Set("Cookie", "sid=onlyA")
	if err := polOOS.CheckRedirect(redirReq, []*http.Request{reqA}); err != nil {
		t.Fatalf("CheckRedirect with AllowOOSRedirects: %v", err)
	}
	if got := redirReq.Header.Get("Cookie"); got != "" {
		t.Errorf("expected Cookie stripped on cross-host redirect, got %q", got)
	}
}

func TestDefaultBrowserHeadersAndOverrides(t *testing.T) {
	pol, err := NewPolicy(Config{
		TargetURLs: []string{"https://target.tld/app/assets/index.js"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	jsReq, _ := http.NewRequest("GET", "https://target.tld/app/assets/index.js", nil)
	pol.ApplyHeaders(jsReq)
	if got := jsReq.Header.Get("User-Agent"); got != DefaultUserAgent {
		t.Errorf("User-Agent = %q, want DefaultUserAgent", got)
	}
	if got := jsReq.Header.Get("Accept"); got != "*/*" {
		t.Errorf("Accept = %q, want */*", got)
	}
	if got := jsReq.Header.Get("Referer"); got != "https://target.tld/" {
		t.Errorf("Referer for .js = %q, want https://target.tld/", got)
	}

	// Custom -H Referer and User-Agent must override defaults.
	polOverride, err := NewPolicy(Config{
		TargetURLs: []string{"https://target.tld/app/assets/index.js"},
		RawHeaders: []string{
			"Referer: https://target.tld/app/",
			"User-Agent: custom-bugbounty-ua",
		},
	})
	if err != nil {
		t.Fatalf("NewPolicy override: %v", err)
	}
	ovReq, _ := http.NewRequest("GET", "https://target.tld/app/assets/index.js", nil)
	polOverride.ApplyHeaders(ovReq)
	if got := ovReq.Header.Get("Referer"); got != "https://target.tld/app/" {
		t.Errorf("overridden Referer = %q, want https://target.tld/app/", got)
	}
	if got := ovReq.Header.Get("User-Agent"); got != "custom-bugbounty-ua" {
		t.Errorf("overridden User-Agent = %q, want custom-bugbounty-ua", got)
	}
}

func TestKeywordScopeLimit(t *testing.T) {
	pol, err := NewPolicy(Config{
		TargetURLs: []string{
			"https://groww.in/app.js",
			"https://algotest.xyz/sso-login-groww",
			"https://cdn.thirdparty.com/assets/tracker.js",
		},
		ScopeKeywords: []string{"Groww", "assets"},
		RawHeaders:    []string{"Cookie: sid=onlygroww"},
	})
	if err != nil {
		t.Fatalf("NewPolicy(ScopeKeywords): %v", err)
	}

	// Hostnames containing "groww" or "assets" MUST be in scope.
	for _, allowed := range []string{
		"https://groww.in/api/v1/login",
		"https://assets-netstorage.groww.in/_next/static/chunks/main.js",
		"https://api.groww.in/v2/orders",
		"https://static-assets.example.org/bundle.js",
	} {
		if !pol.InScope(mustURL(t, allowed)) {
			t.Errorf("expected %q to be IN scope for keywords [groww, assets]", allowed)
		}
	}

	// Hostnames NOT containing "groww" or "assets" MUST be blocked—even if path contains "groww" or "assets"!
	for _, blocked := range []string{
		"https://algotest.xyz/sso-login-groww",
		"https://cdn.thirdparty.com/assets/tracker.js",
		"https://google-analytics.com/analytics.js",
		"https://evil.tld/groww",
	} {
		if pol.InScope(mustURL(t, blocked)) {
			t.Errorf("expected %q to be OUT of scope (hostname does not match keywords)", blocked)
		}
	}

	// Redirect to non-matching host MUST be blocked even if redirect path contains keyword.
	origReq, _ := http.NewRequest("GET", "https://groww.in/app.js", nil)
	redirReq, _ := http.NewRequest("GET", "https://algotest.xyz/sso-login-groww", nil)
	if err := pol.CheckRedirect(redirReq, []*http.Request{origReq}); !errors.Is(err, ErrOutOfScopeRedirect) {
		t.Fatalf("expected ErrOutOfScopeRedirect for non-keyword redirect host, got %v", err)
	}
}
