// Package extractor extracts candidate endpoints, HTML <base href>, source maps,
// robots.txt entries, and sitemap.xml URLs from HTTP response bodies.
package extractor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/flysand-ZR-7/urlbinder/internal/lexer"
)

// Result holds everything extracted from a single fetched document.
type Result struct {
	Paths      []string
	SourceMaps []string
	Sitemaps   []string
	DocBase    *url.URL
	AssetBase  *url.URL
}

var (
	urlAttrs = map[string]bool{
		"src":           true,
		"href":          true,
		"action":        true,
		"formaction":    true,
		"poster":        true,
		"cite":          true,
		"data":          true,
		"data-src":      true,
		"data-href":     true,
		"data-url":      true,
		"data-endpoint": true,
		"data-api":      true,
		"data-action":   true,
		"ping":          true,
	}
	metaRefreshURL = regexp.MustCompile(`(?i)\burl\s*=\s*['"]?([^'";\s]+)`)
	webpackPrefix  = regexp.MustCompile(`(?i)^(?:webpack|vite|turbopack|parcel)://[^/]*/`)
	publicPathRe   = regexp.MustCompile(`(?:__webpack_public_path__|\b[A-Za-z_$][A-Za-z0-9_$]{0,4}\.p)\s*=\s*["']((?:https?://[^"' ]+)?/[^"' ]*/)["']`)
)

// SourceMapHeaders returns any SourceMap or X-SourceMap header values.
func SourceMapHeaders(h http.Header) []string {
	var out []string
	for _, key := range []string{"SourceMap", "X-SourceMap"} {
		for _, v := range h.Values(key) {
			if t := strings.TrimSpace(v); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// Extract inspects contentType, src, and body and extracts endpoints and metadata.
func Extract(body []byte, contentType string, src *url.URL) Result {
	// Strip UTF-8 BOM if present.
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	text := string(body)
	ct := strings.ToLower(contentType)

	switch {
	case isSourceMap(src, ct, text):
		return ExtractSourceMap(body)
	case isRobots(src, ct, text):
		return ExtractRobots(text)
	case isSitemap(src, ct, text):
		return ExtractSitemap(body)
	case isHTML(ct, text):
		return ExtractHTML(text, src)
	default:
		return ExtractJS(text, src)
	}
}

// ExtractJS lexes JavaScript/JSON content, detects Webpack publicPath hints,
// handles inline data: source maps, and returns extracted strings and external
// source map URLs.
func ExtractJS(text string, src *url.URL) Result {
	lr := lexer.Scan(text)
	res := Result{
		Paths: lr.Strings,
	}
	if src != nil {
		if m := publicPathRe.FindStringSubmatch(text); len(m) == 2 {
			if parsed, err := url.Parse(m[1]); err == nil {
				res.AssetBase = src.ResolveReference(parsed)
			}
		}
	}
	for _, sm := range lr.SourceMaps {
		if strings.HasPrefix(strings.ToLower(sm), "data:") {
			if decoded, ok := decodeDataURL(sm); ok {
				smRes := ExtractSourceMap(decoded)
				res.Paths = append(res.Paths, smRes.Paths...)
			}
			continue
		}
		res.SourceMaps = append(res.SourceMaps, sm)
	}
	return res
}

type sourceMapDoc struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// ExtractSourceMap parses a JavaScript source map JSON file, extracting both
// original source file paths and endpoints embedded in sourcesContent.
func ExtractSourceMap(body []byte) Result {
	var doc sourceMapDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		// Fall back to JS lexer if malformed JSON.
		return ExtractJS(string(body), nil)
	}
	var res Result
	for _, s := range doc.Sources {
		cleaned := cleanSourceMapPath(s)
		if cleaned != "" {
			res.Paths = append(res.Paths, cleaned)
		}
	}
	for _, content := range doc.SourcesContent {
		if strings.TrimSpace(content) == "" {
			continue
		}
		lr := lexer.Scan(content)
		res.Paths = append(res.Paths, lr.Strings...)
	}
	return res
}

func cleanSourceMapPath(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "<") {
		return ""
	}
	s = webpackPrefix.ReplaceAllString(s, "")
	s = strings.TrimPrefix(s, "webpack:///")
	s = strings.TrimPrefix(s, "file:///")
	// Drop bundler runtime / third-party module paths.
	lower := strings.ToLower(s)
	if strings.Contains(lower, "node_modules/") || strings.HasPrefix(lower, "webpack/") {
		return ""
	}
	// Strip webpack query hashes like ?abcd
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// ExtractRobots parses Allow, Disallow, and Sitemap directives from robots.txt.
func ExtractRobots(text string) Result {
	var res Result
	for _, line := range strings.Split(text, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		switch key {
		case "sitemap":
			res.Sitemaps = append(res.Sitemaps, val)
			res.Paths = append(res.Paths, val)
		case "allow", "disallow":
			// Strip robots wildcard/end-anchor suffixes so paths bind cleanly.
			val = strings.TrimSuffix(val, "$")
			if star := strings.IndexByte(val, '*'); star >= 0 {
				val = val[:star]
			}
			val = strings.TrimSpace(val)
			if len(val) >= 2 && strings.HasPrefix(val, "/") {
				res.Paths = append(res.Paths, val)
			}
		}
	}
	return res
}

// ExtractSitemap extracts <loc> URLs from sitemap.xml or sitemap index XML.
func ExtractSitemap(body []byte) Result {
	var res Result
	dec := xml.NewDecoder(bytes.NewReader(body))
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			stack = append(stack, name)
			if name == "loc" {
				var loc string
				if err := dec.DecodeElement(&loc, &t); err == nil {
					loc = strings.TrimSpace(loc)
					if loc != "" {
						res.Paths = append(res.Paths, loc)
						if len(stack) >= 2 && stack[len(stack)-2] == "sitemap" {
							res.Sitemaps = append(res.Sitemaps, loc)
						}
					}
				}
				// DecodeElement consumed the matching EndElement.
				stack = stack[:len(stack)-1]
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return res
}

// ExtractHTML scans an HTML document with a zero-dependency tokenizer, reading
// <base href>, quoted and unquoted URL attributes, srcset, meta refresh, and
// inline <script> blocks (including JSON script blocks like __NEXT_DATA__).
func ExtractHTML(text string, src *url.URL) Result {
	var res Result
	n := len(text)
	i := 0

	for i < n {
		lt := strings.IndexByte(text[i:], '<')
		if lt < 0 {
			break
		}
		i += lt

		// Skip HTML comments <!-- ... -->
		if strings.HasPrefix(text[i:], "<!--") {
			if end := strings.Index(text[i+4:], "-->"); end >= 0 {
				i += 4 + end + 3
				continue
			}
			break
		}

		// Skip declarations / processing instructions (<!DOCTYPE ...>, <?xml ...>)
		if i+1 < n && (text[i+1] == '!' || text[i+1] == '?' || text[i+1] == '/') {
			if gt := strings.IndexByte(text[i+1:], '>'); gt >= 0 {
				i += 1 + gt + 1
				continue
			}
			break
		}

		// Parse start tag name.
		j := i + 1
		for j < n && isTagNameChar(text[j]) {
			j++
		}
		if j == i+1 {
			i++
			continue
		}
		tagName := strings.ToLower(text[i+1 : j])

		// Parse tag attributes until unquoted '>'.
		attrs, endIdx := parseTagAttrs(text, j)
		i = endIdx

		// Handle <base href="..."> (first valid <base href> wins per HTML5).
		if tagName == "base" && res.DocBase == nil {
			if href := strings.TrimSpace(attrs["href"]); href != "" && src != nil {
				if parsed, err := url.Parse(href); err == nil {
					res.DocBase = src.ResolveReference(parsed)
				}
			}
		}

		// Handle <meta http-equiv="refresh" content="0; url=...">
		if tagName == "meta" && strings.EqualFold(strings.TrimSpace(attrs["http-equiv"]), "refresh") {
			if content := attrs["content"]; content != "" {
				if m := metaRefreshURL.FindStringSubmatch(content); len(m) == 2 {
					res.Paths = append(res.Paths, strings.TrimSpace(m[1]))
				}
			}
		}

		// Collect URL-bearing attributes.
		for k, v := range attrs {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if k == "srcset" {
				res.Paths = append(res.Paths, parseSrcset(v)...)
				continue
			}
			if urlAttrs[k] {
				if k == "ping" {
					for _, tok := range strings.Fields(v) {
						res.Paths = append(res.Paths, tok)
					}
				} else {
					res.Paths = append(res.Paths, v)
				}
			}
		}

		// Handle <script>...</script> body.
		if tagName == "script" && !isSelfClosed(text, endIdx) {
			closeStart, closeEnd := findClosingTag(text, i, "script")
			scriptBody := text[i:closeStart]
			if strings.TrimSpace(scriptBody) != "" {
				jsRes := ExtractJS(scriptBody, src)
				res.Paths = append(res.Paths, jsRes.Paths...)
				res.SourceMaps = append(res.SourceMaps, jsRes.SourceMaps...)
				if res.AssetBase == nil && jsRes.AssetBase != nil {
					res.AssetBase = jsRes.AssetBase
				}
			}
			i = closeEnd
			continue
		}

		// Skip raw <style>...</style> blocks to avoid CSS false positives.
		if tagName == "style" && !isSelfClosed(text, endIdx) {
			_, closeEnd := findClosingTag(text, i, "style")
			i = closeEnd
		}
	}

	return res
}

func parseTagAttrs(s string, i int) (map[string]string, int) {
	attrs := make(map[string]string)
	n := len(s)
	for i < n {
		// Skip whitespace and '/'
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '/') {
			i++
		}
		if i >= n {
			return attrs, n
		}
		if s[i] == '>' {
			return attrs, i + 1
		}

		// Read attribute name.
		nameStart := i
		for i < n && !isAttrDelim(s[i]) {
			i++
		}
		if i == nameStart {
			i++
			continue
		}
		name := strings.ToLower(s[nameStart:i])

		// Skip whitespace before '='
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= n || s[i] != '=' {
			attrs[name] = ""
			continue
		}
		i++ // consume '='

		// Skip whitespace after '='
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= n {
			return attrs, n
		}

		var rawVal string
		if s[i] == '"' || s[i] == '\'' {
			q := s[i]
			i++
			valStart := i
			for i < n && s[i] != q {
				i++
			}
			rawVal = s[valStart:i]
			if i < n {
				i++ // consume closing quote
			}
		} else {
			valStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' && s[i] != '>' {
				i++
			}
			rawVal = s[valStart:i]
		}
		attrs[name] = html.UnescapeString(rawVal)
	}
	return attrs, n
}

func parseSrcset(v string) []string {
	var out []string
	for _, entry := range strings.Split(v, ",") {
		fields := strings.Fields(strings.TrimSpace(entry))
		if len(fields) > 0 && fields[0] != "" {
			out = append(out, fields[0])
		}
	}
	return out
}

func isSelfClosed(s string, endIdx int) bool {
	if endIdx < 2 || endIdx > len(s) {
		return false
	}
	return s[endIdx-2] == '/'
}

func findClosingTag(s string, start int, tag string) (int, int) {
	lower := strings.ToLower(s[start:])
	needle := "</" + tag
	offset := 0
	for {
		idx := strings.Index(lower[offset:], needle)
		if idx < 0 {
			return len(s), len(s)
		}
		pos := offset + idx
		after := pos + len(needle)
		if after < len(lower) {
			ch := lower[after]
			if ch == '>' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				gt := strings.IndexByte(lower[after:], '>')
				if gt < 0 {
					return start + pos, len(s)
				}
				return start + pos, start + after + gt + 1
			}
		}
		offset = pos + len(needle)
	}
}

func isTagNameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == ':'
}

func isAttrDelim(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '=' || c == '>' || c == '/'
}

func isSourceMap(src *url.URL, ct, text string) bool {
	if src != nil && strings.HasSuffix(strings.ToLower(src.Path), ".map") {
		return true
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && strings.Contains(ct, "json") &&
		strings.Contains(trimmed, `"sources"`) && strings.Contains(trimmed, `"version"`) {
		return true
	}
	return false
}

func isRobots(src *url.URL, ct, text string) bool {
	if src == nil || !strings.EqualFold(src.Path, "/robots.txt") {
		return false
	}
	if strings.Contains(ct, "html") {
		return false
	}
	trimmed := strings.TrimSpace(text)
	return !strings.HasPrefix(trimmed, "<")
}

func isSitemap(src *url.URL, ct, text string) bool {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "<") {
		return false
	}
	head := trimmed
	if len(head) > 1024 {
		head = head[:1024]
	}
	lowerHead := strings.ToLower(head)
	if strings.Contains(lowerHead, "<urlset") || strings.Contains(lowerHead, "<sitemapindex") {
		return true
	}
	if (strings.Contains(ct, "xml") || (src != nil && strings.HasSuffix(strings.ToLower(src.Path), ".xml"))) &&
		strings.Contains(lowerHead, "<loc>") {
		return true
	}
	return false
}

func isHTML(ct, text string) bool {
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return true
	}
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") || strings.Contains(ct, "json") {
		return false
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "<") {
		return false
	}
	head := trimmed
	if len(head) > 64 {
		head = head[:64]
	}
	lower := strings.ToLower(head)
	prefixes := []string{
		"<!doctype", "<html", "<head", "<body", "<script", "<div", "<meta",
		"<link", "<base", "<form", "<section", "<main", "<nav", "<article",
		"<iframe", "<a ", "<!--",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func decodeDataURL(u string) ([]byte, bool) {
	comma := strings.IndexByte(u, ',')
	if comma < 0 {
		return nil, false
	}
	meta := strings.ToLower(u[:comma])
	payload := u[comma+1:]
	if strings.Contains(meta, ";base64") {
		b, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(payload)
			if err != nil {
				return nil, false
			}
		}
		return b, true
	}
	decoded, err := url.QueryUnescape(payload)
	if err != nil {
		return nil, false
	}
	return []byte(decoded), true
}
