// Package filter validates, normalizes, and categorizes extracted endpoint and
// URL candidates while filtering out minified JS noise, MIME types, timezones,
// dates, base64 blobs, npm module IDs, and pure template placeholders.
package filter

import (
	"regexp"
	"strings"
)

// Category describes the high-level type of a discovered endpoint.
type Category string

const (
	CategoryAPI       Category = "api"
	CategoryJS        Category = "js"
	CategorySourceMap Category = "sourcemap"
	CategoryConfig    Category = "config"
	CategoryAsset     Category = "asset"
	CategoryDocument  Category = "document"
	CategoryURL       Category = "url"
	CategoryOther     Category = "other"
)

// AllCategories lists every valid category tag.
var AllCategories = []Category{
	CategoryAPI,
	CategoryJS,
	CategorySourceMap,
	CategoryConfig,
	CategoryAsset,
	CategoryDocument,
	CategoryURL,
	CategoryOther,
}

var (
	allowed = regexp.MustCompile(`^[A-Za-z0-9_\-./~%@:+?&=#\[\],{}]+$`)

	// Full URLs including domain names, IPv4, IPv6, localhost, and templated hosts with a path.
	fullURL = regexp.MustCompile(`(?i)^((https?|wss?):)?//(([A-Za-z0-9\-_]+\.)+[A-Za-z]{2,}|localhost|\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\])(:\d+)?([/?#].*)?$`)

	// Templated host URL like https://{param}/api/v1/users (must have a non-empty path).
	templatedURL = regexp.MustCompile(`(?i)^((https?|wss?):)?//\{param\}(:\d+)?/[A-Za-z0-9_\-./~%@:+?&=#{}]+$`)

	// Dotfiles and well-known sensitive paths.
	dotPath = regexp.MustCompile(`(?i)^\.(well-known/[^\s]+|env(\.[A-Za-z0-9_\-]+)?|htaccess|htpasswd|git/[^\s]+|gitignore|DS_Store|npmrc|dockerignore)$`)

	// File extensions commonly interesting in web recon and static asset mapping.
	fileExt = regexp.MustCompile(`(?i)^[A-Za-z0-9_][A-Za-z0-9_\-.~{}]*\.(js|mjs|cjs|jsx|ts|tsx|css|scss|less|map|json|xml|ya?ml|toml|ini|txt|md|html?|php|aspx?|ashx|asmx|axd|jsp|do|action|cfm|cgi|env|bak|old|orig|swp|sql|config|conf|properties|log|pdf|csv|xls|xlsx|doc|docx|zip|tar|gz|tgz|rar|7z|wasm|graphql|gql|wsdl|wadl|proto|pem|key|crt|db|sqlite3?|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|riv)([?#].*)?$`)

	// Multi-segment relative path like assets/x.css or api/v1/users.
	relative = regexp.MustCompile(`^[A-Za-z0-9_\-{][A-Za-z0-9_\-.{}]*/[^ ]*$`)

	// MIME types (matched only when NOT a real asset filename like image/logo.png).
	mimeType = regexp.MustCompile(`(?i)^(application|text|image|audio|video|font|multipart|message|model|chemical|x-shader)/[\w.+\-*]+$`)

	// Timezones, date format tokens, numeric ratios.
	noise = regexp.MustCompile(`^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Brazil|Canada|Chile|Etc|Europe|Indian|Mexico|Pacific|US)/|^[MDYmdyHhs]{1,4}(/[MDYmdyHhs]{1,4})+$|^\d+(/\d+)+$`)

	// Pure base64-looking tokens containing '/' and '+' or '='.
	base64Blob = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}/[A-Za-z0-9+/=]{8,}$`)

	// Redux/Flux action constants & error enum codes like FD/GET_FD_ORDER_DATA or PaymentsError/INCORRECT_VPA.
	actionEnum = regexp.MustCompile(`^[A-Za-z0-9_]+/[A-Z][A-Z0-9_]{2,}$`)

	// Template route parameters: {slug}, {param}, [searchId], :slug, :path+
	templateSegment = regexp.MustCompile(`\{[A-Za-z0-9_\-]+\}|/\[[A-Za-z0-9_\-.]+\]|/:[A-Za-z_][A-Za-z0-9_]*\+?(?:/|$|\?)`)

	hasAlnum = regexp.MustCompile(`[A-Za-z0-9]`)
	hasLower = regexp.MustCompile(`[a-z]`)
)

var xmlNamespaces = []string{
	"http://www.w3.org/",
	"https://www.w3.org/",
	"http://schemas.openxmlformats.org/",
	"https://schemas.openxmlformats.org/",
	"http://schemas.microsoft.com/",
	"https://schemas.microsoft.com/",
	"http://ns.adobe.com/",
	"https://ns.adobe.com/",
	"http://purl.org/dc/",
	"https://purl.org/dc/",
	"http://xmlns.com/",
	"https://xmlns.com/",
	"http://json-schema.org/",
	"https://json-schema.org/",
}

var commonSlashNoise = map[string]bool{
	"n/a":           true,
	"y/n":           true,
	"w/o":           true,
	"c/o":           true,
	"a/b":           true,
	"on/off":        true,
	"yes/no":        true,
	"true/false":    true,
	"and/or":        true,
	"or/and":        true,
	"he/she":        true,
	"his/her":       true,
	"him/her":       true,
	"min/max":       true,
	"up/down":       true,
	"left/right":    true,
	"start/end":     true,
	"open/close":    true,
	"show/hide":     true,
	"read/write":    true,
	"input/output":  true,
	"client/server": true,
	"km/h":          true,
	"m/s":           true,
	"px/em":         true,
	"kb/s":          true,
	"mb/s":          true,
	"gb/s":          true,
	"http/1.0":      true,
	"http/1.1":      true,
	"http/2":        true,
	"http/3":        true,
	"tls/1.0":       true,
	"tls/1.1":       true,
	"tls/1.2":       true,
	"tls/1.3":       true,
	"utf-8/16":      true,
	"utc/gmt":       true,
	"gmt/utc":       true,
	"am/pm":         true,
	"en/us":         true,
	"en/gb":         true,
}

var npmInternalPrefixes = []string{
	"node_modules/",
	"./node_modules/",
	"../node_modules/",
	"core-js/",
	"babel-runtime/",
	"@babel/",
	"regenerator-runtime/",
	"react-dom/",
	"scheduler/",
	"prop-types/",
	"tslib/",
	"object-assign/",
	"webpack/",
}

var nextVirtualRoutes = map[string]bool{
	"/_app":       true,
	"/_document":  true,
	"/_error":     true,
	"/_not-found": true,
}

// Firebase JS SDK error codes (e.g. auth/user-not-found, auth/network-request-failed).
var sdkErrorCodes = map[string]bool{
	"auth/multi-factor-auth-required": true,
	"auth/network-request-failed":     true,
	"auth/no-auth-event":              true,
	"auth/user-disabled":              true,
	"auth/user-not-found":             true,
	"auth/user-token-expired":         true,
	"auth/wrong-password":             true,
	"auth/invalid-email":              true,
	"auth/invalid-credential":         true,
	"auth/email-already-in-use":       true,
	"auth/too-many-requests":          true,
	"auth/popup-closed-by-user":       true,
	"auth/popup-blocked":              true,
	"auth/operation-not-allowed":      true,
	"auth/requires-recent-login":      true,
	"auth/weak-password":              true,
	"auth/account-exists-with-different-credential": true,
	"auth/cancelled-popup-request":    true,
	"auth/internal-error":             true,
	"auth/invalid-api-key":            true,
	"auth/invalid-user-token":         true,
	"auth/argument-error":             true,
}

// HasTemplatePlaceholder reports whether u contains unresolved route/template
// placeholders such as {param}, {slug}, [searchId], or :city.
func HasTemplatePlaceholder(u string) bool {
	if strings.Contains(u, "{param}") {
		return true
	}
	return templateSegment.MatchString(u)
}

// Normalize cleans a candidate string before validation and binding.
func Normalize(p string) string {
	p = strings.TrimSpace(p)
	// Template/concat pattern like `{param}/api/v1/users` -> `/api/v1/users`.
	if strings.HasPrefix(p, "{param}/") {
		p = p[len("{param}"):]
	}
	// Strip dangling empty query marker like `/all?` or `/api/v1/pricing?`.
	if strings.HasSuffix(p, "?") && len(p) > 1 {
		p = strings.TrimSuffix(p, "?")
	}
	return p
}

// hasRealAlnumOutsideParam ensures the candidate has real static characters
// rather than being purely `{param}` placeholders (e.g. `{param}/{param}` or
// `/{param}` or `{param}.js`).
func hasRealAlnumOutsideParam(p string) bool {
	stripped := strings.ReplaceAll(p, "{param}", "")
	if !hasAlnum.MatchString(stripped) {
		return false
	}
	// Reject bare placeholder filename like `{param}.js` or `./{param}.js`.
	clean := strings.TrimPrefix(stripped, "./")
	clean = strings.TrimPrefix(clean, "../")
	clean = strings.TrimPrefix(clean, "/")
	if strings.HasPrefix(clean, ".") && !strings.Contains(clean[1:], "/") && !dotPath.MatchString(clean) {
		return false
	}
	return true
}

func isXMLNamespace(p string) bool {
	lower := strings.ToLower(p)
	for _, ns := range xmlNamespaces {
		if strings.HasPrefix(lower, ns) {
			return true
		}
	}
	return false
}

func isNPMInternal(p string) bool {
	lower := strings.ToLower(p)
	for _, pre := range npmInternalPrefixes {
		if strings.HasPrefix(lower, pre) {
			return true
		}
	}
	return false
}

func isBase64Noise(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || strings.Contains(p, "://") {
		return false
	}
	pathPart := splitPathOnly(p)
	if hasKnownFileExt(pathPart) {
		return false
	}
	if base64Blob.MatchString(pathPart) {
		return true
	}
	// Contains '+' or '=' outside query string with '/' -> almost always base64.
	if strings.Contains(pathPart, "/") && strings.ContainsAny(pathPart, "+=") {
		return true
	}
	return false
}

func splitPathOnly(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

func hasKnownFileExt(pathOnly string) bool {
	// Check last path segment against known file extensions.
	seg := pathOnly
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	return fileExt.MatchString(seg)
}

// IsEndpoint reports whether p is a valid URL, path, or interesting filename.
func IsEndpoint(p string) bool {
	p = Normalize(p)
	if len(p) < 2 || len(p) > 2000 || !allowed.MatchString(p) || !hasRealAlnumOutsideParam(p) {
		return false
	}
	lower := strings.ToLower(p)

	// Reject non-web URI schemes explicitly.
	if idx := strings.Index(lower, ":"); idx > 0 {
		scheme := lower[:idx]
		if !strings.ContainsAny(scheme, "/.?#") {
			switch scheme {
			case "http", "https", "ws", "wss":
				// allowed
			case "javascript", "mailto", "tel", "data", "blob", "about", "chrome",
				"file", "urn", "vbscript", "cid", "webpack", "node", "vite", "ftp":
				return false
			}
		}
	}

	switch {
	case fullURL.MatchString(p):
		return !isXMLNamespace(p)
	case templatedURL.MatchString(p):
		return true
	case strings.Contains(p, "://") || strings.HasPrefix(p, "//"):
		return false
	case isNPMInternal(p):
		return false
	case commonSlashNoise[lower] || commonSlashNoise[strings.TrimPrefix(lower, "/")]:
		return false
	case sdkErrorCodes[lower]:
		return false
	case actionEnum.MatchString(splitPathOnly(p)):
		return false
	case noise.MatchString(p):
		return false
	case mimeType.MatchString(p) && !hasKnownFileExt(splitPathOnly(p)):
		return false
	case isBase64Noise(p):
		return false
	case dotPath.MatchString(p):
		return true
	case strings.HasPrefix(p, "/"):
		if strings.HasPrefix(p, "/=") || strings.HasPrefix(p, "/*") || strings.HasPrefix(p, "/+") {
			return false
		}
		// Reject 2-char regex flag strings like "/g", "/i", "/m".
		if len(p) == 2 {
			return false
		}
		pathOnly := splitPathOnly(p)
		if nextVirtualRoutes[strings.ToLower(pathOnly)] {
			return false
		}
		// Reject single-letter two-segment paths like "/a/b", "/a/i".
		trimmed := strings.Trim(pathOnly, "/")
		if parts := strings.Split(trimmed, "/"); len(parts) == 2 && len(parts[0]) == 1 && len(parts[1]) == 1 {
			return false
		}
		// Reject single-segment ALL_CAPS constants like "/USD", "/TGT", "/SENTRY_OPTIONAL_PREFIX", "/SENTRY_OPTIONAL_PREFIX{param}".
		noParam := strings.ReplaceAll(trimmed, "{param}", "")
		if !strings.Contains(trimmed, "/") && noParam != "" && !hasLower.MatchString(noParam) && !strings.Contains(noParam, ".") {
			return false
		}
		return true
	case strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../"):
		return true
	}

	if fileExt.MatchString(p) {
		return true
	}
	if relative.MatchString(p) {
		pathOnly := splitPathOnly(p)
		if strings.HasSuffix(pathOnly, ",") {
			return false
		}
		// Relative paths without leading '/', './', '../', or file extension that
		// start with an uppercase letter or '_' are almost always UI labels
		// (Buy/Sell, Bonus/Split, CEO/MD), UA strings (Deno/, Bun/, Trident/,
		// Node.js/), protocol tokens (NATS/1.0, TLS/SSL), or internal prefixes (_PROOF/).
		if (pathOnly[0] >= 'A' && pathOnly[0] <= 'Z') || pathOnly[0] == '_' {
			return false
		}
		parts := strings.Split(pathOnly, "/")
		// Drop single-segment trailing-slash tokens like "axios/" or single-letter
		// pairs like "a/b" or SDK version strings like "axios/{param}" / "b/{param}/o".
		if len(parts) == 2 && (parts[1] == "" || parts[1] == "{param}") {
			return false
		}
		if len(parts) == 2 && len(parts[0]) == 1 && len(parts[1]) == 1 {
			return false
		}
		if len(parts) >= 2 && len(parts[0]) == 1 && parts[1] == "{param}" {
			return false
		}
		return true
	}
	return false
}

// Classify assigns a Category tag to a validated endpoint or bound URL.
func Classify(fullOrPath string) Category {
	pathOnly := strings.ToLower(splitPathOnly(fullOrPath))
	// Strip scheme+host if full URL so extension/prefix checks examine path.
	isFullURL := strings.Contains(pathOnly, "://") || strings.HasPrefix(pathOnly, "//")
	uPath := pathOnly
	if idx := strings.Index(uPath, "://"); idx >= 0 {
		rest := uPath[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			uPath = rest[slash:]
		} else {
			uPath = "/"
		}
	} else if strings.HasPrefix(uPath, "//") {
		rest := uPath[2:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			uPath = rest[slash:]
		} else {
			uPath = "/"
		}
	}

	switch {
	case strings.HasSuffix(uPath, ".map"):
		return CategorySourceMap
	case hasAnySuffix(uPath, ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"):
		return CategoryJS
	case hasAnySuffix(uPath, ".env", ".json", ".xml", ".yaml", ".yml", ".toml", ".ini",
		".conf", ".config", ".properties", ".bak", ".old", ".orig", ".swp", ".sql",
		".log", ".db", ".sqlite", ".sqlite3", ".pem", ".key", ".crt", ".wsdl", ".wadl", ".proto") ||
		strings.Contains(uPath, "/.well-known/") || strings.HasPrefix(uPath, ".well-known/") ||
		strings.Contains(uPath, "/.env") || strings.Contains(uPath, "/.git/") ||
		strings.HasSuffix(uPath, "/robots.txt") || uPath == "robots.txt" ||
		strings.HasSuffix(uPath, "/sitemap.xml") || uPath == "sitemap.xml":
		return CategoryConfig
	case hasAnySuffix(uPath, ".css", ".scss", ".less", ".svg", ".png", ".jpg", ".jpeg",
		".gif", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp4", ".webm", ".mp3", ".wasm"):
		return CategoryAsset
	case hasAnySuffix(uPath, ".html", ".htm", ".php", ".asp", ".aspx", ".ashx", ".asmx",
		".axd", ".jsp", ".do", ".action", ".cfm", ".cgi", ".pdf", ".csv", ".txt", ".md",
		".xls", ".xlsx", ".doc", ".docx", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z"):
		return CategoryDocument
	}

	if isAPIPath(uPath) || strings.Contains(fullOrPath, "{param}") {
		return CategoryAPI
	}
	if isFullURL && (uPath == "/" || uPath == "") {
		return CategoryURL
	}
	if isFullURL {
		return CategoryURL
	}
	return CategoryOther
}

func isAPIPath(uPath string) bool {
	padded := "/" + strings.TrimPrefix(uPath, "/")
	apiMarkers := []string{
		"/api/", "/api", "/v1/", "/v2/", "/v3/", "/v4/",
		"/graphql", "/gql", "/rest/", "/rpc/", "/trpc/",
		"/oauth", "/auth/", "/token", "/login", "/logout", "/signin", "/signup", "/register",
		"/admin", "/internal/", "/webhook", "/ws/", "/socket",
		"/swagger", "/openapi", "/api-docs", "/health", "/metrics", "/actuator",
	}
	for _, m := range apiMarkers {
		if strings.HasSuffix(m, "/") {
			if strings.Contains(padded, m) {
				return true
			}
		} else if padded == m || strings.HasPrefix(padded, m+"/") {
			return true
		}
	}
	return false
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}
