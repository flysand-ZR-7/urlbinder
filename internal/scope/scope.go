// Package scope enforces target host boundaries, blocks out-of-scope redirects,
// and binds custom HTTP headers (such as Cookies and Authorization tokens) to
// authorized hosts so credentials never leak across targets or programs.
package scope

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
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
		norm, _, ok := NormalizeTargetURL(raw)
		if !ok {
			continue
		}
		u, err := url.Parse(norm)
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

var nonHostFileExts = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true,
	"css": true, "scss": true, "less": true, "map": true,
	"html": true, "htm": true, "xhtml": true, "xml": true, "svg": true,
	"json": true, "jsonl": true, "yaml": true, "yml": true, "toml": true, "ini": true,
	"txt": true, "log": true, "csv": true, "pdf": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "ico": true,
	"woff": true, "woff2": true, "ttf": true, "eot": true, "otf": true,
	"gz": true, "tar": true, "tgz": true, "rar": true, "7z": true,
	"php": true, "asp": true, "aspx": true, "jsp": true, "cgi": true,
	"rb": true, "go": true, "java": true, "class": true, "jar": true,
	"wasm": true, "exe": true, "dll": true, "bak": true, "tmp": true,
}

// NormalizeTargetURL normalizes a user-supplied target line (from -u, -l, or
// stdin) into a canonical http(s) URL. Bare hostnames and subdomains (such as
// subfinder output "api.target.tld", "sub.target.tld:8443", "host.tld/app.js",
// or "//cdn.target.tld/a.js") default to https:// (or http:// when port :80 is
// explicitly given). Whitespace-annotated tool lines (e.g. httpx output
// "https://host.tld [200]" or "api.target.tld [200]") and ANSI color codes are
// also cleaned automatically.
//
// Returns (normalizedURL, upgradedBareHost, ok).
func NormalizeTargetURL(raw string) (string, bool, bool) {
	token, ok := extractTargetToken(raw)
	if !ok {
		return "", false, false
	}

	// Already has an explicit scheme (e.g. https://, http://, ftp://).
	if strings.Contains(token, "://") {
		u, err := url.Parse(token)
		if err != nil || !isWebScheme(u.Scheme) || u.Host == "" {
			return "", false, false
		}
		if strings.Contains(u.Hostname(), "*") {
			return "", false, false
		}
		return token, false, true
	}

	// Scheme-relative URL: //cdn.target.tld/app.js
	if strings.HasPrefix(token, "//") {
		cand := "https:" + token
		u, err := url.Parse(cand)
		if err != nil || u.Host == "" || !isValidBareHost(u.Hostname()) {
			return "", false, false
		}
		return cand, true, true
	}

	// Reject relative paths like /api/v1, ./app.js, ../foo.
	if strings.HasPrefix(token, "/") || strings.HasPrefix(token, ".") {
		return "", false, false
	}

	// Trim a single trailing DNS root dot on bare hostnames (e.g. "api.etoro.com.").
	if !strings.ContainsAny(token, "/?#") && strings.HasSuffix(token, ".") && !strings.HasSuffix(token, "..") {
		token = strings.TrimSuffix(token, ".")
	}

	authority := token
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	if authority == "" {
		return "", false, false
	}

	scheme := "https"
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx <= 1 {
			return "", false, false
		}
		rest := authority[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", false, false
			}
			portStr := rest[1:]
			if !isValidPort(portStr) {
				return "", false, false
			}
			if portStr == "80" {
				scheme = "http"
			}
		}
	} else if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		// Reject non-web schemes such as javascript:alert(1), mailto:a@b, data:text/html.
		portStr := authority[colon+1:]
		if !isValidPort(portStr) {
			return "", false, false
		}
		if portStr == "80" {
			scheme = "http"
		}
	}

	cand := scheme + "://" + token
	u, err := url.Parse(cand)
	if err != nil || u.Host == "" || !isValidBareHost(u.Hostname()) {
		return "", false, false
	}
	return cand, true, true
}

func extractTargetToken(s string) (string, bool) {
	s = strings.TrimSpace(stripANSI(strings.TrimPrefix(s, "\uFEFF")))
	if s == "" || strings.HasPrefix(s, "#") {
		return "", false
	}
	if !strings.ContainsAny(s, " \t") {
		return s, true
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", false
	}
	for _, f := range fields {
		if hasWebSchemePrefix(f) {
			return f, true
		}
	}
	if len(fields) >= 2 && looksLikeToolAnnotation(fields[1]) {
		return fields[0], true
	}
	return "", false
}

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';' || s[j] == '?') {
				j++
			}
			if j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z')) {
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hasWebSchemePrefix(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func looksLikeToolAnnotation(tok string) bool {
	if tok == "" {
		return false
	}
	if tok[0] == '[' || tok[0] == '(' {
		return true
	}
	return len(tok) == 3 && tok[0] >= '1' && tok[0] <= '5' &&
		tok[1] >= '0' && tok[1] <= '9' && tok[2] >= '0' && tok[2] <= '9'
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func isValidBareHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || len(tld) > 63 {
		return false
	}
	if nonHostFileExts[tld] {
		return false
	}
	if strings.HasPrefix(tld, "xn--") {
		if len(tld) <= 4 {
			return false
		}
		for i := 4; i < len(tld); i++ {
			c := tld[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	} else {
		for i := 0; i < len(tld); i++ {
			if tld[i] < 'a' || tld[i] > 'z' {
				return false
			}
		}
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
