package lexer

import (
	"slices"
	"strings"
	"testing"
)

func TestScanStringsAndEscapes(t *testing.T) {
	src := `
		const a = "\/api\/v1\/users";
		const b = "\x2fapi\x2fv2\x2fitems";
		const c = "\u002fapi\u002fv3\u002forders";
		const d = "\u{2F}api\u{2F}v4\u{2F}health";
		const badHex = "\x1g/keep";
		const cont = "/api/line\
continuation";
	` + "const contCRLF = \"/api/crlf\\\r\ncontinuation\";"
	res := Scan(src)
	want := []string{
		"/api/v1/users",
		"/api/v2/items",
		"/api/v3/orders",
		"/api/v4/health",
		"x1g/keep",
		"/api/linecontinuation",
		"/api/crlfcontinuation",
	}
	for _, w := range want {
		if !slices.Contains(res.Strings, w) {
			t.Errorf("expected %q in %v", w, res.Strings)
		}
	}
}

func TestScanRegexAndPropertyAccess(t *testing.T) {
	src := `
		// /comment/ignored
		/* /block/ignored */
		function check(x) { return /\/fake\/regex\/path/gi.test(x); }
		if (ok) /also\/ignored/.exec(x);
		// obj.return is a property, NOT keyword 'return', so '/' is division!
		const ratio = obj.return / 2;
		const real = "/api/v1/after-division";
	`
	res := Scan(src)
	if slices.Contains(res.Strings, "/comment/ignored") || slices.Contains(res.Strings, "/block/ignored") {
		t.Fatalf("comments should not be extracted: %v", res.Strings)
	}
	if slices.Contains(res.Strings, "/fake/regex/path") {
		t.Fatalf("regex literal should not be extracted: %v", res.Strings)
	}
	if !slices.Contains(res.Strings, "/api/v1/after-division") {
		t.Fatalf("expected /api/v1/after-division after obj.return / 2, got %v", res.Strings)
	}
}

func TestScanTemplatesAndConcatenations(t *testing.T) {
	src := `
		const u1 = "/api/" + "v1/" + "users";
		const u2 = "/api/v1/users/" + userId + "/settings";
		const u3 = "/api/v1/items/" + encodeURIComponent(item.id) + "/detail";
		const u4 = e.p + "assets/chunk-abc123.js";
		const u5 = apiBase + "/api/v1/orders";
		const u6 = ` + "`${origin}/api/v2/profile/${id}`" + `;
		const logMsg = "Fetching " + "/api/v1/secret-debug";
		const nested = "/outer/" + fn("/api/v1/inner") + "/end";
	`
	res := Scan(src)
	want := []string{
		"/api/v1/users",
		"/api/v1/users/{param}/settings",
		"/api/v1/items/{param}/detail",
		"assets/chunk-abc123.js",
		"/api/v1/orders",
		"{param}/api/v2/profile/{param}",
		"/api/v1/secret-debug",
		"/api/v1/inner",
		"/outer/{param}/end",
	}
	for _, w := range want {
		if !slices.Contains(res.Strings, w) {
			t.Errorf("expected %q in %v", w, res.Strings)
		}
	}
}

func TestScanSourceMappingComments(t *testing.T) {
	src := `
		console.log("/api/ping");
		//# sourceMappingURL=index.js.map
		/*# sourceMappingURL=assets/vendor.js.map */
	`
	res := Scan(src)
	if !slices.Contains(res.SourceMaps, "index.js.map") {
		t.Errorf("missing line comment sourcemap: %v", res.SourceMaps)
	}
	if !slices.Contains(res.SourceMaps, "assets/vendor.js.map") {
		t.Errorf("missing block comment sourcemap: %v", res.SourceMaps)
	}
}

func TestScanMinifiedSingleLineNoPanic(t *testing.T) {
	// Simulate a large minified single-line bundle with regexes, templates, and strings.
	var sb strings.Builder
	for i := 0; i < 500; i++ {
		sb.WriteString(`var a=1/2,b=/a\/b/g,c="/api/v1/ep` + string(rune('a'+(i%26))) + `";`)
	}
	res := Scan(sb.String())
	if len(res.Strings) != 500 {
		t.Fatalf("expected 500 strings, got %d", len(res.Strings))
	}
}
