// Package output formats, filters, and writes urlbinder findings in human,
// silent (pipeline), or JSON Lines format with deterministic sorting.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/flysand-ZR-7/urlbinder/internal/filter"
)

// Finding represents a single bound endpoint discovered from a source document.
type Finding struct {
	URL           string          `json:"url"`
	RawPath       string          `json:"raw_path"`
	Source        string          `json:"source"`
	Category      filter.Category `json:"category"`
	Depth         int             `json:"depth"`
	InScope       bool            `json:"in_scope"`
	Status        int             `json:"status,omitempty"`
	ContentLength int64           `json:"content_length,omitempty"`
	ContentType   string          `json:"content_type,omitempty"`
}

// Options controls output formatting and filtering.
type Options struct {
	Silent      bool
	JSONL       bool
	OutFile     string
	Categories  map[filter.Category]bool // nil/empty means include all
	MatchCodes  map[int]bool             // nil/empty means include all status codes
	OnlyInScope bool
	ShowTags    bool
	Probed      bool
}

// ParseStatusCodes parses a comma-separated list of HTTP status codes (e.g. "200,201,301,401,403").
func ParseStatusCodes(raw string) (map[int]bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := make(map[int]bool)
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		code, err := strconv.Atoi(p)
		if err != nil || code < 100 || code > 599 {
			return nil, fmt.Errorf("invalid HTTP status code %q in -mc", p)
		}
		out[code] = true
	}
	return out, nil
}

// ParseCategories parses a comma-separated list of category names (e.g. "api,js,config").
func ParseCategories(raw string) (map[filter.Category]bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	valid := make(map[filter.Category]bool, len(filter.AllCategories))
	for _, c := range filter.AllCategories {
		valid[c] = true
	}
	out := make(map[filter.Category]bool)
	for _, part := range strings.Split(raw, ",") {
		c := filter.Category(strings.ToLower(strings.TrimSpace(part)))
		if c == "" {
			continue
		}
		if !valid[c] {
			return nil, fmt.Errorf("unknown category %q (valid: api, js, sourcemap, config, asset, document, url, other)", part)
		}
		out[c] = true
	}
	return out, nil
}

// FilterAndSort returns deterministically sorted copies of rawPaths and findings
// matching opts.
func FilterAndSort(rawPaths []string, findings []Finding, opts Options) ([]string, []Finding) {
	sortedPaths := append([]string(nil), rawPaths...)
	sort.Strings(sortedPaths)

	filtered := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if opts.OnlyInScope && !f.InScope {
			continue
		}
		if len(opts.Categories) > 0 && !opts.Categories[f.Category] {
			continue
		}
		if len(opts.MatchCodes) > 0 && !opts.MatchCodes[f.Status] {
			continue
		}
		filtered = append(filtered, f)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].URL != filtered[j].URL {
			return filtered[i].URL < filtered[j].URL
		}
		if filtered[i].RawPath != filtered[j].RawPath {
			return filtered[i].RawPath < filtered[j].RawPath
		}
		return filtered[i].Source < filtered[j].Source
	})
	return sortedPaths, filtered
}

// Write formats and emits results to w and (if opts.OutFile != "") writes to disk.
func Write(w io.Writer, rawPaths []string, findings []Finding, opts Options) error {
	sortedPaths, filtered := FilterAndSort(rawPaths, findings, opts)

	var fileBuf strings.Builder

	if opts.JSONL {
		for _, f := range filtered {
			b, err := json.Marshal(f)
			if err != nil {
				return err
			}
			line := string(b) + "\n"
			if _, err := io.WriteString(w, line); err != nil {
				return err
			}
			if opts.OutFile != "" {
				fileBuf.WriteString(line)
			}
		}
	} else {
		if !opts.Silent {
			fmt.Fprintf(w, "\n[+] Stage 1: %d endpoints/files collected\n", len(sortedPaths))
			for _, p := range sortedPaths {
				fmt.Fprintf(w, "  %s\n", p)
			}
			fmt.Fprintf(w, "\n[+] Stage 2: %d bound URLs\n", len(filtered))
		}
		for _, f := range filtered {
			if opts.Silent {
				fmt.Fprintln(w, f.URL)
			} else if opts.Probed || opts.ShowTags {
				var meta []string
				if opts.ShowTags || opts.Probed {
					meta = append(meta, "["+string(f.Category)+"]")
				}
				if f.Status > 0 {
					meta = append(meta, fmt.Sprintf("[%d]", f.Status))
				}
				if len(meta) > 0 {
					fmt.Fprintf(w, "%s  %s\n", f.URL, strings.Join(meta, " "))
				} else {
					fmt.Fprintln(w, f.URL)
				}
			} else {
				fmt.Fprintln(w, f.URL)
			}
			if opts.OutFile != "" {
				fileBuf.WriteString(f.URL + "\n")
			}
		}
	}

	if opts.OutFile != "" {
		if err := os.WriteFile(opts.OutFile, []byte(fileBuf.String()), 0o600); err != nil {
			return err
		}
	}
	return nil
}
