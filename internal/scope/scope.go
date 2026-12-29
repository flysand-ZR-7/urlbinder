// Package scope enforces target host boundaries, blocks out-of-scope redirects,
// and binds custom HTTP headers (such as Cookies and Authorization tokens) to
// authorized hosts so credentials never leak across targets or programs.
package scope

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/flysand-ZR-7/urlbinder/internal/binder"
)

// DefaultUserAgent is a standard browser User-Agent used to avoid trivial
// WAF/CDN User-Agent blocks on static JS/HTML assets. Override with -ua or -H.
const DefaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// ErrOutOfScopeRedirect is returned by CheckRedirect when a redirect attempts
// to leave the configured target scope.
var ErrOutOfScopeRedirect = errors.New("blocked out-of-scope redirect")

var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"x-api-key":           true,
	"api-key":             true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-csrf-token":        true,
	"x-xsrf-token":        true,
}

// HeaderRule represents one HTTP header bound either globally (HostPattern == "")
// or to a specific host / wildcard subdomain pattern (e.g. "target.tld" or "*.target.tld").
type HeaderRule struct {
	HostPattern string
	Name        string
	Value       string
}

// Policy defines which hosts are in scope and how redirects and headers behave.
type Policy struct {
	hosts             map[string]bool // normalized hostname (without default port)
	keywords          []string        // optional case-insensitive hostname keywords (--inscope)
	allowSubdomains   bool
	allowOOSRedirects bool
	headers           []HeaderRule
	userAgent         string
}

// Config configures a scope Policy.
type Config struct {
	TargetURLs         []string
	ExtraScopeHosts    []string
	ScopeKeywords      []string // if non-empty, ONLY hosts containing at least one keyword are in scope
	AllowSubdomains    bool
	AllowOOSRedirects  bool
	RawHeaders         []string // "Name: Value" or "host.tld|Name: Value"
	HeaderHosts        []string // optional explicit host list for plain -H headers
	AllowGlobalHeaders bool     // explicit opt-in to send sensitive headers to multiple hosts
	UserAgent          string
}

// NewPolicy builds and validates a Policy. It returns an error if sensitive
// headers would leak across multiple distinct target hosts without explicit
// host scoping.
func NewPolicy(cfg Config) (*Policy, error) {
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	p := &Policy{
		hosts:             make(map[string]bool),
		allowSubdomains:   cfg.AllowSubdomains,
		allowOOSRedirects: cfg.AllowOOSRedirects,
		userAgent:         ua,
	}

	seenKW := make(map[string]bool)
	for _, kw := range cfg.ScopeKeywords {
		k := strings.ToLower(strings.TrimSpace(kw))
		if k != "" && !seenKW[k] {
			seenKW[k] = true
			p.keywords = append(p.keywords, k)
		}
	}

	initialHosts := make(map[string]bool)
	for _, raw := range cfg.TargetURLs {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || !isWebScheme(u.Scheme) || u.Host == "" {
			continue
		}
		if len(p.keywords) > 0 && !p.matchesKeyword(u.Hostname()) {
			continue
		}
		h := binder.NormalizeHost(u.Scheme, u.Host)
		p.hosts[h] = true
		initialHosts[h] = true
	}
	for _, eh := range cfg.ExtraScopeHosts {
		h := normalizePattern(eh)
		if h != "" {
			if len(p.keywords) > 0 && !p.matchesKeyword(stripPort(h)) {
				continue
			}
			p.hosts[h] = true
		}
	}

	// Parse header host bindings (-header-host).
	var defaultHeaderHosts []string
	for _, hh := range cfg.HeaderHosts {
		if norm := normalizePattern(hh); norm != "" {
			defaultHeaderHosts = append(defaultHeaderHosts, norm)
		}
	}

	// If no explicit -header-host was passed and all targets belong to a single
	// host, automatically bind plain -H headers to that host so they never leak.
	autoBindSingleHost := ""
	if len(defaultHeaderHosts) == 0 && len(initialHosts) == 1 {
		for h := range initialHosts {
			autoBindSingleHost = h
		}
	}

	for _, rawH := range cfg.RawHeaders {
		rule, err := parseHeaderRule(rawH)
		if err != nil {
			return nil, err
		}

		// Explicit per-header host syntax: "host.tld|Name: Value"
		if rule.HostPattern != "" {
			p.headers = append(p.headers, rule)
			continue
		}

		// Plain "-H Name: Value" with explicit -header-host list.
		if len(defaultHeaderHosts) > 0 {
			for _, hh := range defaultHeaderHosts {
				r := rule
				r.HostPattern = hh
				p.headers = append(p.headers, r)
			}
			continue
		}

		// Plain "-H Name: Value" with single target host -> auto-bind safely.
		if autoBindSingleHost != "" {
			rule.HostPattern = autoBindSingleHost
			p.headers = append(p.headers, rule)
			continue
		}

		// Multiple distinct hosts with no host binding: refuse sensitive headers
		// unless explicitly opted in.
		if isSensitiveHeader(rule.Name) && len(initialHosts) > 1 && !cfg.AllowGlobalHeaders {
			return nil, fmt.Errorf(
				"refusing to send sensitive header %q to %d different hosts; bind it with -header-host <host> or -H \"host.tld|%s: ...\" (or pass -allow-global-headers to override)",
				rule.Name, len(initialHosts), rule.Name,
			)
		}

		p.headers = append(p.headers, rule)
	}

	return p, nil
}

// InScope reports whether u belongs to an authorized target host.
// When ScopeKeywords (--inscope) are configured, the URL's hostname MUST
// contain at least one configured keyword (case-insensitive).
func (p *Policy) InScope(u *url.URL) bool {
	if u == nil || !isWebScheme(u.Scheme) || u.Host == "" {
		return false
	}
	hostname := strings.ToLower(u.Hostname())
	if len(p.keywords) > 0 {
		return p.matchesKeyword(hostname)
	}
	normHost := binder.NormalizeHost(u.Scheme, u.Host)
	if p.hosts[normHost] {
		return true
	}
	if p.hosts[hostname] {
		return true
	}
	if p.allowSubdomains && !isIPLiteral(hostname) {
		for allowed := range p.hosts {
			allowedName := stripPort(allowed)
			if isIPLiteral(allowedName) {
				continue
			}
			if strings.HasSuffix(hostname, "."+allowedName) {
				return true
			}
		}
	}
	return false
}

func (p *Policy) matchesKeyword(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	for _, kw := range p.keywords {
		if strings.Contains(h, kw) {
			return true
		}
	}
	return false
}

// ScopeKeywords returns the active --inscope host keywords, if any.
func (p *Policy) ScopeKeywords() []string {
	return append([]string(nil), p.keywords...)
}

func isIPLiteral(host string) bool {
	if strings.Contains(host, ":") {
		return true // IPv6
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return host != ""
}

// ApplyHeaders attaches browser-compatible default headers and all
// host-authorized custom headers to req.
func (p *Policy) ApplyHeaders(req *http.Request) {
	req.Header.Set("User-Agent", p.userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if req.URL != nil && isStaticAssetPath(req.URL.Path) {
		req.Header.Set("Referer", binder.CanonicalOrigin(req.URL)+"/")
	}

	var cookies []string
	for _, r := range p.headers {
		if !headerMatchesURL(r.HostPattern, req.URL) {
			continue
		}
		lowerName := strings.ToLower(r.Name)
		switch lowerName {
		case "host":
			req.Host = r.Value
		case "cookie":
			cookies = append(cookies, r.Value)
		default:
			req.Header.Set(r.Name, r.Value)
		}
	}
	if len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
}

func isStaticAssetPath(p string) bool {
	lower := strings.ToLower(p)
	for _, ext := range []string{".js", ".mjs", ".cjs", ".map", ".css"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// CheckRedirect enforces redirect hop limits, blocks out-of-scope redirects
// (unless AllowOOSRedirects is enabled), and strips any custom headers that
// are not authorized for the redirect target host.
func (p *Policy) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if !p.allowOOSRedirects && !p.InScope(req.URL) {
		return fmt.Errorf("%w: %s", ErrOutOfScopeRedirect, req.URL.Redacted())
	}

	// Clear all custom headers and re-apply only those explicitly allowed for
	// the redirect destination host.
	for _, r := range p.headers {
		if strings.EqualFold(r.Name, "host") {
			req.Host = ""
			continue
		}
		req.Header.Del(r.Name)
	}
	p.ApplyHeaders(req)
	return nil
}

// ScopeHosts returns a copy of the normalized hosts currently in scope
// (or keyword descriptors when --inscope keywords are active).
func (p *Policy) ScopeHosts() []string {
	if len(p.keywords) > 0 {
		return []string{"keywords: " + strings.Join(p.keywords, ", ")}
	}
	out := make([]string, 0, len(p.hosts))
	for h := range p.hosts {
		out = append(out, h)
	}
	return out
}

func parseHeaderRule(raw string) (HeaderRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return HeaderRule{}, fmt.Errorf("empty header")
	}
	var hostPattern string
	headerPart := raw

	// Support optional host-bound syntax: "host.tld|Header: value" or "*.host.tld|Header: value"
	// Only treat '|' as host delimiter when it appears before the first ':'.
	colonIdx := strings.IndexByte(raw, ':')
	if colonIdx <= 0 {
		return HeaderRule{}, fmt.Errorf("invalid header %q: expected 'Name: value' or 'host|Name: value'", raw)
	}
	if pipeIdx := strings.IndexByte(raw[:colonIdx], '|'); pipeIdx > 0 {
		hostPattern = normalizePattern(raw[:pipeIdx])
		headerPart = strings.TrimSpace(raw[pipeIdx+1:])
	}

	name, val, ok := strings.Cut(headerPart, ":")
	if !ok {
		return HeaderRule{}, fmt.Errorf("invalid header %q: missing ':'", raw)
	}
	name = strings.TrimSpace(name)
	val = strings.TrimSpace(val)
	if name == "" {
		return HeaderRule{}, fmt.Errorf("invalid header %q: empty header name", raw)
	}
	return HeaderRule{
		HostPattern: hostPattern,
		Name:        name,
		Value:       val,
	}, nil
}

func headerMatchesURL(pattern string, u *url.URL) bool {
	if pattern == "" {
		return true
	}
	if u == nil {
		return false
	}
	normHost := binder.NormalizeHost(u.Scheme, u.Host)
	hostname := strings.ToLower(u.Hostname())
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		base := pattern[2:]   // "example.com"
		return hostname == base || strings.HasSuffix(hostname, suffix)
	}
	return normHost == pattern || hostname == pattern
}

func isSensitiveHeader(name string) bool {
	return sensitiveHeaders[strings.ToLower(strings.TrimSpace(name))]
}

func isWebScheme(scheme string) bool {
	s := strings.ToLower(scheme)
	return s == "http" || s == "https"
}

func normalizePattern(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	// Allow passing a URL or bare host in -header-host.
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil && u.Host != "" {
			return binder.NormalizeHost(u.Scheme, u.Host)
		}
	}
	h = strings.TrimSuffix(h, ":443")
	h = strings.TrimSuffix(h, ":80")
	return h
}

func stripPort(hostPort string) string {
	if strings.HasPrefix(hostPort, "[") {
		if idx := strings.LastIndex(hostPort, "]"); idx >= 0 {
			return hostPort[1:idx]
		}
		return hostPort
	}
	if idx := strings.IndexByte(hostPort, ':'); idx >= 0 {
		return hostPort[:idx]
	}
	return hostPort
}
