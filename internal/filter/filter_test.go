package filter

import "testing"

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"{param}/api/v1/users":        "/api/v1/users",
		"  /api/v1/orders  ":          "/api/v1/orders",
		"/api/v1/users/{param}/roles": "/api/v1/users/{param}/roles",
		"/api/v1/pricing?":            "/api/v1/pricing",
		"/all?":                       "/all",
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
		"Intraday-mock-flow.webm",
		"/api/v1/login/check_email",
		"/api/v1/blogs/{slug}",
		"/api/v1/blogs/category/:slug",
		"/bff/stocks/gql/bonds",
		"/blog/[searchId]",
		"app-assets/us-stocks/rive/mds_rive_usstocks_onboarding.riv",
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
		// Real-world Next.js/React/Redux/Sentry/Firebase bundle noise
		"BUY/SELL",
		"Buy/Sell",
		"Bonus/Split",
		"CEO/MD",
		"Dividend/share",
		"Gainers/Losers",
		"Invest/Apply",
		"Pledge/unpledge",
		"Price/unit",
		"Qty/Amt",
		"Stock/ETF/MF",
		"TLS/SSL",
		"TSL/TGT",
		"Bun/",
		"Deno/",
		"Trident/",
		"Node.js/",
		"NATS/1.0",
		"SIGN/",
		"_PROOF/",
		"JsCore/{param}/{param}",
		"FD/GET_FD_ORDER_DATA",
		"PaymentsError/INCORRECT_VPA",
		"PaymentsError/NO_PAYMENT_CONTEXT_PASSED",
		"/SENTRY_OPTIONAL_PREFIX",
		"/SENTRY_OPTIONAL_PREFIX{param}",
		"/TGT",
		"/USD",
		"/_app",
		"/_document",
		"/_error",
		"/_not-found",
		"/a/b",
		"/a/i",
		"/about-us$",
		"/banking/*",
		"/blog*",
		"auth/user-not-found",
		"auth/network-request-failed",
		"auth/multi-factor-auth-required",
		"axios/{param}",
		"b/{param}/o",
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

func TestHasTemplatePlaceholder(t *testing.T) {
	templated := []string{
		"https://target.tld/api/v1/users/{param}",
		"https://target.tld/api/v1/blogs/{slug}",
		"https://target.tld/api/v1/blogs/category/:slug",
		"https://target.tld/api/v1/metal-rates/cities/:city/graph",
		"https://target.tld/_next/:path+",
		"https://target.tld/blog/[searchId]",
		"https://target.tld/blog/category/[searchId]/page/[pageNumber]",
	}
	for _, u := range templated {
		if !HasTemplatePlaceholder(u) {
			t.Errorf("HasTemplatePlaceholder(%q) = false, want true", u)
		}
	}

	concrete := []string{
		"https://target.tld/api/v1/login/user",
		"https://target.tld:8443/api/v1/health",
		"http://[::1]:8080/internal",
		"https://target.tld/api/v1/aiki?state=",
	}
	for _, u := range concrete {
		if HasTemplatePlaceholder(u) {
			t.Errorf("HasTemplatePlaceholder(%q) = true, want false", u)
		}
	}
}
