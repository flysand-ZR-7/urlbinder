package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flysand-ZR-7/urlbinder/internal/filter"
)

func TestWriteJSONLAndCategoryFilterAndSorting(t *testing.T) {
	findings := []Finding{
		{URL: "https://target.tld/z.js", RawPath: "/z.js", Source: "https://target.tld/", Category: filter.CategoryJS, InScope: true},
		{URL: "https://target.tld/api/v1/a", RawPath: "/api/v1/a", Source: "https://target.tld/z.js", Category: filter.CategoryAPI, InScope: true, Status: 200},
		{URL: "https://other.tld/api/ext", RawPath: "https://other.tld/api/ext", Source: "https://target.tld/z.js", Category: filter.CategoryAPI, InScope: false},
	}

	cats, err := ParseCategories("api")
	if err != nil {
		t.Fatalf("ParseCategories: %v", err)
	}

	tmp := filepath.Join(t.TempDir(), "out.jsonl")
	var buf bytes.Buffer
	err = Write(&buf, []string{"/z.js", "/api/v1/a"}, findings, Options{
		JSONL:       true,
		Categories:  cats,
		OnlyInScope: true,
		OutFile:     tmp,
	})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 filtered JSONL line, got %d: %s", len(lines), buf.String())
	}
	var got Finding
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if got.URL != "https://target.tld/api/v1/a" || got.Status != 200 || got.Category != filter.CategoryAPI {
		t.Errorf("unexpected JSONL finding: %+v", got)
	}

	disk, err := os.ReadFile(tmp)
	if err != nil || string(disk) != buf.String() {
		t.Fatalf("output file mismatch: err=%v, content=%q", err, string(disk))
	}
}

func TestWriteSilentDeterministicOrder(t *testing.T) {
	findings := []Finding{
		{URL: "https://target.tld/b", RawPath: "/b", Category: filter.CategoryOther, InScope: true},
		{URL: "https://target.tld/a", RawPath: "/a", Category: filter.CategoryOther, InScope: true},
	}
	var buf bytes.Buffer
	if err := Write(&buf, []string{"/b", "/a"}, findings, Options{Silent: true}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := "https://target.tld/a\nhttps://target.tld/b\n"
	if buf.String() != want {
		t.Errorf("got %q, want %q", buf.String(), want)
	}
}

func TestMatchStatusCodesFilter(t *testing.T) {
	mc, err := ParseStatusCodes("200,401,403")
	if err != nil {
		t.Fatalf("ParseStatusCodes: %v", err)
	}
	findings := []Finding{
		{URL: "https://target.tld/live", RawPath: "/live", Category: filter.CategoryAPI, InScope: true, Status: 200},
		{URL: "https://target.tld/missing", RawPath: "/missing", Category: filter.CategoryAPI, InScope: true, Status: 404},
		{URL: "https://target.tld/protected", RawPath: "/protected", Category: filter.CategoryAPI, InScope: true, Status: 403},
	}
	var buf bytes.Buffer
	if err := Write(&buf, nil, findings, Options{Silent: true, MatchCodes: mc}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := "https://target.tld/live\nhttps://target.tld/protected\n"
	if buf.String() != want {
		t.Errorf("MatchCodes filter got %q, want %q", buf.String(), want)
	}
}
