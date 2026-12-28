// Package binder resolves extracted relative paths, bare filenames, protocol-
// relative URLs, and absolute URLs into canonical full URLs relative to the
// source document (respecting HTML <base href>, Vite/Webpack path overlaps,
// and user-supplied -base).
package binder

import (
	"net/url"
	"path"
	"strings"
)

const paramSentinel = "__URLBINDER_PARAM__"

// Options controls URL binding behavior.
type Options struct {
	// BaseURL overrides the root for non-overlapping relative API paths (e.g. api/v1/users).
	BaseURL string
	// DocBase is the resolved HTML <base href="..."> URL, if present in the source document.
	DocBase *url.URL
	// AssetBase is an optional JS bundler publicPath (e.g. __webpack_public_path__ or e.p = "/static/app/"),
	// applied only to non-overlapping relative static asset paths (.js/.mjs/.cjs/.css/.wasm/.map).
	AssetBase *url.URL
}

// Bind resolves rawPath against src into a canonical full URL.
func Bind(src *url.URL, rawPath string, opts Options) string {
	refBase := src
	if opts.DocBase != nil {
		refBase = opts.DocBase
	}
	root := canonicalOrigin(refBase)

	// Protocol-relative URL: //cdn.host/x.js
	if strings.HasPrefix(rawPath, "//") {
		return canonicalizeURL(refBase.Scheme + ":" + rawPath)
	}

	pathPart, suffix := splitPathSuffix(rawPath)

	// Already a full URL with scheme (http://, https://, ws://, wss://).
	if hasWebScheme(pathPart) {
		return canonicalizeURL(rawPath)
	}

	// Root-relative path: /api/trips
	if strings.HasPrefix(pathPart, "/") {
		cleaned := cleanURLPath(pathPart)
		return root + cleaned + suffix
	}

	// Explicit relative path: ./chunk.js or ../api/v1
	if strings.HasPrefix(pathPart, "./") || strings.HasPrefix(pathPart, "../") {
		if resolved, ok := resolveRelativePreserveParam(refBase, rawPath); ok {
			return canonicalizeURL(resolved)
		}
	}

	dir := baseDir(refBase)

	// Split ONLY the path portion (not query/fragment) so query values containing
	// '/' (e.g. chunk.js?next=/home) still treat chunk.js as a bare filename.
	first := strings.SplitN(pathPart, "/", 2)

	// Overlap rule: /app/assets/index.js + assets/x.css => /app/assets/x.css
	if len(first) == 2 {
		if i := strings.LastIndex(dir, "/"+first[0]+"/"); i >= 0 {
			cleaned := cleanURLPath(dir[:i+1] + pathPart)
			return root + cleaned + suffix
		}
	}

	// Bare filename: sibling of the document that mentions it.
	if len(first) == 1 {
		cleaned := cleanURLPath(dir + pathPart)
		return root + cleaned + suffix
	}

	// Multi-segment relative path with HTML <base href> set (and no explicit -base).
	if opts.DocBase != nil && opts.BaseURL == "" {
		cleaned := cleanURLPath(dir + pathPart)
		return root + cleaned + suffix
	}

	// Multi-segment relative static asset with JS bundler AssetBase (e.g. e.p = "/static/app/").
	if opts.AssetBase != nil && isBundlerAsset(pathPart) {
		aRoot := canonicalOrigin(opts.AssetBase)
		aDir := baseDir(opts.AssetBase)
		cleaned := cleanURLPath(aDir + pathPart)
		return aRoot + cleaned + suffix
	}

	// Remaining relative paths (e.g. api/v1/users): bind under -base or site root.
	if opts.BaseURL != "" {
		return canonicalizeURL(strings.TrimRight(opts.BaseURL, "/") + "/" + rawPath)
	}
	cleaned := cleanURLPath("/" + pathPart)
	return root + cleaned + suffix
}

// StripFragment removes any #fragment from a URL (used for HTTP crawl dedup).
func StripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// CanonicalOrigin returns scheme://host with lowercase host and default port stripped.
func CanonicalOrigin(u *url.URL) string {
	return canonicalOrigin(u)
}

func canonicalOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := NormalizeHost(scheme, u.Host)
	return scheme + "://" + host
}

// NormalizeHost lowercases a host and strips default ports (:80 for http/ws, :443 for https/wss).
func NormalizeHost(scheme, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	switch strings.ToLower(scheme) {
	case "http", "ws":
		h = strings.TrimSuffix(h, ":80")
	case "https", "wss":
		h = strings.TrimSuffix(h, ":443")
	}
	return h
}

func hasWebScheme(p string) bool {
	lower := strings.ToLower(p)
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") ||
		strings.HasPrefix(lower, "wss://")
}

func isBundlerAsset(pathPart string) bool {
	lower := strings.ToLower(pathPart)
	for _, ext := range []string{".js", ".mjs", ".cjs", ".css", ".wasm", ".map"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func splitPathSuffix(raw string) (string, string) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		return raw[:i], raw[i:]
	}
	return raw, ""
}

func baseDir(u *url.URL) string {
	dir := u.EscapedPath()
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i+1]
	} else {
		dir = "/"
	}
	if dir == "" {
		return "/"
	}
	return dir
}

func cleanURLPath(p string) string {
	if p == "" {
		return "/"
	}
	trailingSlash := strings.HasSuffix(p, "/") && len(p) > 1
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if trailingSlash && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

func resolveRelativePreserveParam(base *url.URL, raw string) (string, bool) {
	safe := strings.ReplaceAll(raw, "{param}", paramSentinel)
	ref, err := url.Parse(safe)
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(ref).String()
	resolved = strings.ReplaceAll(resolved, paramSentinel, "{param}")
	return resolved, true
}

func canonicalizeURL(raw string) string {
	safe := strings.ReplaceAll(raw, "{param}", paramSentinel)
	u, err := url.Parse(safe)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = NormalizeHost(u.Scheme, u.Host)
	out := u.String()
	return strings.ReplaceAll(out, paramSentinel, "{param}")
}
