package filter

import "testing"

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"{param}/api/v1/users":        "/api/v1/users",
		"  /api/v1/orders  ":          "/api/v1/orders",
		"/api/v1/users/{param}/roles": "/api/v1/users/{param}/roles",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsEndpoint(t *testing.T) {
	valid := []string{
		"https://api.target.tld/v1/users",
		"http://127.0.0.1:8080/admin",
		"http://localhost:3000/graphql",
		"http://[::1]:8080/internal",
		"wss://ws.target.tld/socket",
		"//cdn.target.tld/assets/app.js",
		"https://{param}/api/v1/items",
		"/api/trips",
		"/api/v1/users/{param}/profile",
		"{param}/api/v2/orders",
		"./chunk.js",
		"../shared/config.json",
		"chunk.js",
		"chunk.js?v=123&next=/home",
		"assets/x.css",
		"api/v1/users",
		"image/logo.png",
		"font/inter.woff2",
		".env",
		".well-known/openid-configuration",
		".git/config",
	}
	for _, s := range valid {
		if !IsEndpoint(s) {
			t.Errorf("IsEndpoint(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",
		"/",
		"/g",
		"/i",
		"/=",
		"/*",
		"http://www.w3.org/2000/svg",
		"https://www.w3.org/1999/xhtml",
		"http://schemas.openxmlformats.org/spreadsheetml/2006/main",
		"application/json",
		"text/html",
		"image/svg+xml",
		"image/png",
		"America/New_York",
		"US/Eastern",
		"YYYY/MM/DD",
		"16/9",
		"2026/12/28",
		"n/a",
		"on/off",
		"http/1.1",
		"a/b",
		"{param}/{param}",
		"/{param}",
		"{param}.js",
		"javascript:void(0)",
		"mailto:security@target.tld",
		"data:image/png;base64,iVBORw0KGgo=",
		"node_modules/react-dom/client.js",
		"core-js/modules/es.array.map",
		"iVBORw0KGgoAAAANSUhEUgAA/AAAABJRU5ErkJggg==",
		"abcDEF1234567890+/xyz==",
		"has space/in/path",
	}
	for _, s := range invalid {
		if IsEndpoint(s) {
			t.Errorf("IsEndpoint(%q) = true, want false", s)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Category{
		"https://target.tld/api/v1/users":                 CategoryAPI,
		"https://target.tld/graphql":                      CategoryAPI,
		"https://target.tld/app/assets/index.js":          CategoryJS,
		"https://target.tld/app/assets/index.js.map":      CategorySourceMap,
		"https://target.tld/.well-known/jwks.json":        CategoryConfig,
		"https://target.tld/.env":                         CategoryConfig,
		"https://target.tld/robots.txt":                   CategoryConfig,
		"https://target.tld/assets/style.css":             CategoryAsset,
		"https://target.tld/image/logo.png":               CategoryAsset,
		"https://target.tld/admin/login.php":              CategoryDocument,
		"https://external.example.com/":                   CategoryURL,
		"/dashboard/overview":                             CategoryOther,
		"https://target.tld/users/{param}/notifications":  CategoryAPI,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%q) = %q, want %q", in, got, want)
		}
	}
}
