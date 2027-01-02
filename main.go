// urlbinder extracts endpoints and files from JS, HTML, source maps, robots.txt,
// and sitemap.xml, then binds each to a canonical full URL within strict scope.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/flysand-ZR-7/urlbinder/internal/binder"
	"github.com/flysand-ZR-7/urlbinder/internal/crawler"
	"github.com/flysand-ZR-7/urlbinder/internal/extractor"
	"github.com/flysand-ZR-7/urlbinder/internal/filter"
	"github.com/flysand-ZR-7/urlbinder/internal/output"
	"github.com/flysand-ZR-7/urlbinder/internal/scope"
	"github.com/flysand-ZR-7/urlbinder/internal/tree"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "2.6.0"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type cliValidationError struct{ msg string }

func (e cliValidationError) Error() string { return e.msg }

type cliFlags struct {
	one                string
	list               string
	localFile          string
	srcURL             string
	outFile            string
	treeFile           string
	noTree             bool
	printTree          bool
	depth              int
	threads            int
	rate               int
	timeout            time.Duration
	maxSizeMB          int64
	base               string
	originFlag         string
	proxyURL           string
	userAgent          string
	silent             bool
	jsonl              bool
	tags               bool
	catFilter          string
	matchCodesFlag     string
	onlyInScope        bool
	insecure           bool
	allowSubs          bool
	allowOOSRedirects  bool
	noRedirects        bool
	noDedup            bool
	extraScope         string
	headerHosts        string
	allowGlobalHeaders bool
	sourceMaps         bool
	robots             bool
	probe              bool
	verbose            bool
	showVersion        bool
	hdrs               multiFlag
	inscopeFlags       multiFlag
}

func newCLIFlagSet(cfg *cliFlags, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("urlbinder", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&cfg.one, "u", "", "single target URL or host (e.g. https://target.tld/app.js or target.tld)")
	fs.StringVar(&cfg.list, "l", "", "file with one URL or hostname per line (use '-' for stdin)")
	fs.StringVar(&cfg.localFile, "f", "", "parse a local JS/HTML/.map/robots/sitemap file offline (use '-' for stdin)")
	fs.StringVar(&cfg.srcURL, "src", "", "original source URL for binding paths extracted from -f")
	fs.StringVar(&cfg.outFile, "o", "", "save output to file")
	fs.StringVar(&cfg.treeFile, "tree", "", "custom path for discovery tree log file (auto-created by default; bare -tree keeps auto filename)")
	fs.BoolVar(&cfg.noTree, "no-tree", false, "disable automatic discovery tree log file creation")
	fs.BoolVar(&cfg.printTree, "print-tree", false, "print the discovery tree to stdout")
	fs.IntVar(&cfg.depth, "d", 0, "follow discovered in-scope JS N levels deep")
	fs.IntVar(&cfg.threads, "c", 5, "concurrent requests")
	fs.IntVar(&cfg.rate, "rl", 10, "max requests per second (0 = unlimited)")
	fs.DurationVar(&cfg.timeout, "timeout", 20*time.Second, "per-request HTTP timeout")
	fs.Int64Var(&cfg.maxSizeMB, "max-size", 30, "max response body size in MiB")
	fs.StringVar(&cfg.base, "base", "", "base URL for relative API paths like api/v1/x")
	fs.StringVar(&cfg.originFlag, "origin", "", "app origin URL for binding root-relative API/app routes when scanning CDN JS (e.g. https://target.tld)")
	fs.StringVar(&cfg.proxyURL, "proxy", "", "HTTP/SOCKS proxy URL (e.g. http://127.0.0.1:8080)")
	fs.StringVar(&cfg.userAgent, "ua", scope.DefaultUserAgent, "custom User-Agent header")
	fs.BoolVar(&cfg.silent, "silent", false, "print only bound URLs (clean for piping)")
	fs.BoolVar(&cfg.jsonl, "jsonl", false, "output JSON Lines with source, category, and metadata")
	fs.BoolVar(&cfg.tags, "tags", false, "display category tags next to bound URLs")
	fs.StringVar(&cfg.catFilter, "cat", "", "filter output by comma-separated categories (api,js,sourcemap,config,asset,document,url,other)")
	fs.StringVar(&cfg.matchCodesFlag, "mc", "", "filter probed output to comma-separated HTTP status codes (e.g. 200,201,301,302,401,403)")
	fs.BoolVar(&cfg.onlyInScope, "in-scope", false, "emit only in-scope bound URLs")
	fs.BoolVar(&cfg.insecure, "k", false, "skip TLS certificate verification")
	fs.BoolVar(&cfg.allowSubs, "subs", false, "include subdomains of target hosts in scope")
	fs.BoolVar(&cfg.allowOOSRedirects, "follow-oos", false, "allow redirects to out-of-scope hosts (headers still stripped)")
	fs.BoolVar(&cfg.noRedirects, "no-redirects", false, "skip HTTP 3xx redirects instead of following them (HTTP 200 only)")
	fs.BoolVar(&cfg.noDedup, "no-dedup", false, "disable SHA-256 duplicate response body deduplication (dedup is ON by default)")
	fs.StringVar(&cfg.extraScope, "scope", "", "additional in-scope hosts (comma-separated)")
	fs.StringVar(&cfg.headerHosts, "header-host", "", "bind plain -H headers to these comma-separated hosts")
	fs.BoolVar(&cfg.allowGlobalHeaders, "allow-global-headers", false, "allow sending sensitive -H headers to multiple hosts")
	fs.BoolVar(&cfg.sourceMaps, "sourcemaps", false, "fetch and parse discovered in-scope .map source maps")
	fs.BoolVar(&cfg.robots, "robots", false, "fetch robots.txt and sitemap.xml for in-scope origins")
	fs.BoolVar(&cfg.probe, "probe", false, "probe discovered in-scope URLs for live HTTP status codes")
	fs.BoolVar(&cfg.verbose, "v", false, "verbose diagnostics on stderr")
	fs.BoolVar(&cfg.showVersion, "version", false, "print version and exit")
	fs.Var(&cfg.hdrs, "H", "custom header 'Name: value' or host-bound 'host.tld|Name: value' (repeatable)")
	fs.Var(&cfg.inscopeFlags, "inscope", "only scan/fetch/crawl/probe hosts containing these comma-separated words (e.g. --inscope groww,assets; repeatable)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "urlbinder v%s — extract JS/HTML endpoints & bind to canonical URLs\n\n", Version)
		fmt.Fprintf(stderr, "Usage:\n")
		fmt.Fprintf(stderr, "  urlbinder -u https://target.tld/app/assets/index.js\n")
		fmt.Fprintf(stderr, "  urlbinder -f index.js -src https://target.tld/app/assets/index.js -o bound.txt\n")
		fmt.Fprintf(stderr, "  urlbinder -l sub.txt -d 2 -sourcemaps -robots -o bound.txt\n")
		fmt.Fprintf(stderr, "  cat urls.txt | urlbinder -silent | httpx -sc -cl\n\n")
		fmt.Fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
	}

	return fs
}

// preprocessArgs rewrites bare "-tree" (when followed by another flag or at the
// end of argv) into "-no-tree=false" so "-tree -o out.txt" keeps automatic tree
// logging enabled instead of swallowing "-o" as the tree filename.
func preprocessArgs(fs *flag.FlagSet, args []string) []string {
	isValueFlag := make(map[string]bool)
	fs.VisitAll(func(fl *flag.Flag) {
		if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			return
		}
		isValueFlag[fl.Name] = true
	})

	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			trimmed := strings.TrimPrefix(arg, "--")
			if trimmed == arg {
				trimmed = strings.TrimPrefix(arg, "-")
			}
			if !strings.Contains(trimmed, "=") {
				if trimmed == "tree" {
					if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
						out = append(out, "-no-tree=false")
						continue
					}
					out = append(out, arg, args[i+1])
					i++
					continue
				}
				if isValueFlag[trimmed] && i+1 < len(args) {
					out = append(out, arg, args[i+1])
					i++
					continue
				}
			}
		}
		out = append(out, arg)
	}
	return out
}

func parseCLI(args []string, stderr io.Writer) (*cliFlags, *flag.FlagSet, error) {
	cfg := &cliFlags{}
	fs := newCLIFlagSet(cfg, stderr)
	cleaned := preprocessArgs(fs, args)
	if err := fs.Parse(cleaned); err != nil {
		return nil, fs, err
	}
	if cfg.outFile != "" && cfg.outFile != "-" && strings.HasPrefix(cfg.outFile, "-") {
		return nil, fs, cliValidationError{fmt.Sprintf("invalid -o filename %q: looks like a flag (did you forget the output filename?)", cfg.outFile)}
	}
	if cfg.treeFile != "" && strings.HasPrefix(cfg.treeFile, "-") {
		return nil, fs, cliValidationError{fmt.Sprintf("invalid -tree filename %q: looks like a flag (use -tree alone for auto filename or -tree <file>)", cfg.treeFile)}
	}
	if fs.NArg() > 0 {
		return nil, fs, cliValidationError{fmt.Sprintf("unexpected positional argument(s): %s (use -u <url> or -l <file>; note: -tree auto-creates a .tree.log file without needing an argument)", strings.Join(fs.Args(), " "))}
	}
	return cfg, fs, nil
}

func main() {
	cfg, fs, err := parseCLI(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		var ve cliValidationError
		if errors.As(err, &ve) {
			fmt.Fprintf(os.Stderr, "[!] %v\n", ve)
			os.Exit(1)
		}
		os.Exit(2)
	}

	if cfg.showVersion {
		fmt.Printf("urlbinder v%s\n", Version)
		return
	}

	cats, err := output.ParseCategories(cfg.catFilter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	matchCodes, err := output.ParseStatusCodes(cfg.matchCodesFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	if len(matchCodes) > 0 && !cfg.probe {
		cfg.probe = true
	}

	var appOrigin *url.URL
	if rawOrigin := strings.TrimSpace(cfg.originFlag); rawOrigin != "" {
		if norm, _, ok := scope.NormalizeTargetURL(rawOrigin); ok {
			rawOrigin = norm
		}
		u, err := url.Parse(rawOrigin)
		if err != nil || (strings.ToLower(u.Scheme) != "http" && strings.ToLower(u.Scheme) != "https") || u.Host == "" {
			fmt.Fprintf(os.Stderr, "[!] invalid -origin URL %q: expected http:// or https:// URL\n", cfg.originFlag)
			os.Exit(1)
		}
		appOrigin = u
	}

	extraHosts := splitCSV(cfg.extraScope)
	if appOrigin != nil {
		extraHosts = append(extraHosts, appOrigin.Host)
	}
	var scopeKeywords []string
	for _, rawKW := range cfg.inscopeFlags {
		scopeKeywords = append(scopeKeywords, splitCSV(rawKW)...)
	}

	maxBytes := cfg.maxSizeMB << 20
	if maxBytes <= 0 {
		maxBytes = 30 << 20
	}

	entryFilter := buildTreeFilter(cats, matchCodes, cfg.onlyInScope)

	// Offline local file mode (-f <file> -src <url>): zero network requests.
	if strings.TrimSpace(cfg.localFile) != "" {
		effectiveSrc := strings.TrimSpace(cfg.srcURL)
		if effectiveSrc == "" {
			effectiveSrc = strings.TrimSpace(cfg.one)
		}
		if effectiveSrc == "" {
			fmt.Fprintf(os.Stderr, "[!] -f requires -src <url> (or -u <url>) so extracted paths can be bound to the target origin\n")
			os.Exit(1)
		}
		if norm, _, ok := scope.NormalizeTargetURL(effectiveSrc); ok {
			effectiveSrc = norm
		}
		pol, err := scope.NewPolicy(scope.Config{
			TargetURLs:      []string{effectiveSrc},
			ExtraScopeHosts: extraHosts,
			ScopeKeywords:   scopeKeywords,
			AllowSubdomains: cfg.allowSubs,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		res, err := runOfflineFile(cfg.localFile, effectiveSrc, cfg.base, appOrigin, maxBytes, pol, os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		if err := output.Write(os.Stdout, res.RawPaths, res.Findings, output.Options{
			Silent:      cfg.silent,
			JSONL:       cfg.jsonl,
			OutFile:     cfg.outFile,
			Categories:  cats,
			OnlyInScope: cfg.onlyInScope,
			ShowTags:    cfg.tags,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		originStr := ""
		if appOrigin != nil {
			originStr = appOrigin.String()
		}
		label := filepath.Base(cfg.localFile)
		if cfg.localFile == "-" {
			if u, err := url.Parse(effectiveSrc); err == nil && u.Hostname() != "" {
				label = u.Hostname()
			} else {
				label = "stdin"
			}
		}
		rep := tree.Report{
			Version:      Version,
			GeneratedAt:  time.Now(),
			InputDesc:    fmt.Sprintf("-f %s (src: %s)", cfg.localFile, effectiveSrc),
			ScopeHosts:   pol.ScopeHosts(),
			Origin:       originStr,
			MaxDepth:     0,
			DepthReached: 0,
			TotalBound:   len(res.Findings),
			TotalCrawled: res.TotalCrawled,
			Roots:        res.TreeRoots,
		}
		emitTree(rep, cfg.treeFile, cfg.outFile, label, cfg.noTree, cfg.printTree, cfg.silent, entryFilter)
		return
	}

	targets, err := readTargets(cfg.one, cfg.list, os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		fs.Usage()
		os.Exit(1)
	}

	pol, err := scope.NewPolicy(scope.Config{
		TargetURLs:         targets,
		ExtraScopeHosts:    extraHosts,
		ScopeKeywords:      scopeKeywords,
		AllowSubdomains:    cfg.allowSubs,
		AllowOOSRedirects:  cfg.allowOOSRedirects,
		RawHeaders:         cfg.hdrs,
		HeaderHosts:        splitCSV(cfg.headerHosts),
		AllowGlobalHeaders: cfg.allowGlobalHeaders,
		UserAgent:          cfg.userAgent,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	cr, err := crawler.New(crawler.Config{
		Policy:       pol,
		Depth:        cfg.depth,
		Threads:      cfg.threads,
		RateLimit:    cfg.rate,
		Timeout:      cfg.timeout,
		MaxBodyBytes: maxBytes,
		BaseURL:      cfg.base,
		Origin:       appOrigin,
		Insecure:     cfg.insecure,
		ProxyURL:     cfg.proxyURL,
		SourceMaps:   cfg.sourceMaps,
		Robots:       cfg.robots,
		Probe:        cfg.probe,
		NoDedup:      cfg.noDedup,
		NoRedirects:  cfg.noRedirects,
		Silent:       cfg.silent,
		Verbose:      cfg.verbose,
		ErrWriter:    os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	defer cr.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res := cr.Run(ctx, targets)

	if err := output.Write(os.Stdout, res.RawPaths, res.Findings, output.Options{
		Silent:      cfg.silent,
		JSONL:       cfg.jsonl,
		OutFile:     cfg.outFile,
		Categories:  cats,
		MatchCodes:  matchCodes,
		OnlyInScope: cfg.onlyInScope,
		ShowTags:    cfg.tags,
		Probed:      cfg.probe,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	originStr := ""
	if appOrigin != nil {
		originStr = appOrigin.String()
	}
	inputDesc, label := describeInput(cfg.one, cfg.list, targets)
	rep := tree.Report{
		Version:          Version,
		GeneratedAt:      time.Now(),
		InputDesc:        inputDesc,
		ScopeHosts:       pol.ScopeHosts(),
		Origin:           originStr,
		MaxDepth:         cfg.depth,
		DepthReached:     res.DepthReached,
		TotalBound:       len(res.Findings),
		TotalCrawled:     res.TotalCrawled,
		SkippedDuplicate: res.SkippedDuplicate,
		Roots:            res.TreeRoots,
	}
	emitTree(rep, cfg.treeFile, cfg.outFile, label, cfg.noTree, cfg.printTree, cfg.silent, entryFilter)
}

func readTargets(one, list string, stdin *os.File) ([]string, error) {
	var targets []string
	if strings.TrimSpace(one) != "" {
		targets = append(targets, strings.TrimSpace(one))
	}
	if list != "" {
		var r io.Reader
		if list == "-" {
			r = stdin
		} else {
			f, err := os.Open(list)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			r = f
		}
		lines, err := scanLines(r)
		if err != nil {
			return nil, err
		}
		targets = append(targets, lines...)
	}

	// Automatically read from stdin if no -u/-l supplied and stdin is piped.
	if len(targets) == 0 && stdin != nil {
		if fi, err := stdin.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			lines, err := scanLines(stdin)
			if err != nil {
				return nil, err
			}
			targets = append(targets, lines...)
		}
	}

	return targets, nil
}

func scanLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func runOfflineFile(filePath, rawSrc, baseURL string, appOrigin *url.URL, maxBytes int64, pol *scope.Policy, stdin io.Reader) (crawler.RunResult, error) {
	if norm, _, ok := scope.NormalizeTargetURL(rawSrc); ok {
		rawSrc = norm
	}
	src, err := url.Parse(rawSrc)
	if err != nil {
		return crawler.RunResult{}, fmt.Errorf("invalid -src URL %q: %w", rawSrc, err)
	}
	scheme := strings.ToLower(src.Scheme)
	if (scheme != "http" && scheme != "https") || src.Host == "" {
		return crawler.RunResult{}, fmt.Errorf("invalid -src URL %q: expected http:// or https:// URL", rawSrc)
	}

	var r io.Reader
	if filePath == "-" {
		r = stdin
	} else {
		f, err := os.Open(filePath)
		if err != nil {
			return crawler.RunResult{}, err
		}
		defer f.Close()
		r = f
	}

	body, err := io.ReadAll(io.LimitReader(r, maxBytes))
	if err != nil {
		return crawler.RunResult{}, err
	}

	ext := extractor.Extract(body, "", src)
	var (
		paths    []string
		findings []output.Finding
		seenPath = make(map[string]bool)
		seenFull = make(map[string]bool)
	)

	rootDisplay := "file: " + filePath
	if filePath == "-" {
		rootDisplay = "stdin"
	}
	rootNode := &tree.Node{
		ID:        rootDisplay,
		Display:   rootDisplay,
		SourceURL: src.String(),
		Kind:      tree.KindOffline,
		Depth:     0,
	}
	if ext.DocBase != nil {
		rootNode.DocBase = ext.DocBase.String()
	}

	record := func(raw string, forceCat filter.Category) {
		norm := filter.Normalize(raw)
		if !filter.IsEndpoint(norm) {
			return
		}
		if !seenPath[norm] {
			seenPath[norm] = true
			paths = append(paths, norm)
		}
		full := binder.Bind(src, norm, binder.Options{
			BaseURL:   baseURL,
			Origin:    appOrigin,
			DocBase:   ext.DocBase,
			AssetBase: ext.AssetBase,
		})
		if seenFull[full] {
			return
		}
		seenFull[full] = true

		cat := forceCat
		if cat == "" {
			cat = filter.Classify(full)
			if cat == filter.CategoryOther || cat == filter.CategoryURL {
				if pCat := filter.Classify(norm); pCat != filter.CategoryOther && pCat != filter.CategoryURL {
					cat = pCat
				}
			}
		}
		inScope := false
		if u, err := url.Parse(full); err == nil {
			inScope = pol.InScope(u)
		}
		findings = append(findings, output.Finding{
			URL:      full,
			RawPath:  norm,
			Source:   src.String(),
			Category: cat,
			Depth:    0,
			InScope:  inScope,
		})
		rootNode.Entries = append(rootNode.Entries, tree.Entry{
			RawPath:  norm,
			BoundURL: full,
			Category: cat,
			InScope:  inScope,
		})
	}

	for _, p := range ext.Paths {
		record(p, "")
	}
	for _, sm := range ext.SourceMaps {
		record(sm, filter.CategorySourceMap)
	}

	return crawler.RunResult{
		RawPaths:     paths,
		Findings:     findings,
		TreeRoots:    []*tree.Node{rootNode},
		DepthReached: 0,
		TotalCrawled: 1,
	}, nil
}

func buildTreeFilter(cats map[filter.Category]bool, matchCodes map[int]bool, onlyInScope bool) func(tree.Entry) bool {
	if len(cats) == 0 && len(matchCodes) == 0 && !onlyInScope {
		return nil
	}
	return func(e tree.Entry) bool {
		if onlyInScope && !e.InScope {
			return false
		}
		if len(cats) > 0 && !cats[e.Category] {
			return false
		}
		if len(matchCodes) > 0 && !matchCodes[e.Status] {
			return false
		}
		return true
	}
}

func describeInput(one, list string, targets []string) (desc, label string) {
	switch {
	case strings.TrimSpace(one) != "" && list == "":
		desc = "-u " + strings.TrimSpace(one)
		if norm, _, ok := scope.NormalizeTargetURL(one); ok {
			if u, err := url.Parse(norm); err == nil && u.Hostname() != "" {
				label = u.Hostname()
			}
		}
	case list == "-":
		desc = fmt.Sprintf("-l - (stdin, %d targets)", len(targets))
		label = hostFromFirst(targets, "stdin")
	case list != "":
		desc = fmt.Sprintf("-l %s (%d targets)", list, len(targets))
		base := filepath.Base(list)
		label = strings.TrimSuffix(base, filepath.Ext(base))
	default:
		desc = fmt.Sprintf("stdin (%d targets)", len(targets))
		label = hostFromFirst(targets, "stdin")
	}
	return desc, label
}

func hostFromFirst(targets []string, fallback string) string {
	for _, t := range targets {
		if norm, _, ok := scope.NormalizeTargetURL(t); ok {
			if u, err := url.Parse(norm); err == nil && u.Hostname() != "" {
				return u.Hostname()
			}
		}
	}
	return fallback
}

func emitTree(rep tree.Report, treePath, outFile, label string, noTree, printTree, silent bool, entryFilter func(tree.Entry) bool) {
	if printTree {
		fmt.Fprint(os.Stdout, "\n"+tree.Render(rep, entryFilter))
	}
	if noTree {
		return
	}
	dest := strings.TrimSpace(treePath)
	if dest == "" {
		dest = tree.DefaultFilename(outFile, label, rep.GeneratedAt)
	}
	if err := tree.WriteFile(dest, rep, entryFilter); err != nil {
		fmt.Fprintf(os.Stderr, "[!] failed to write tree log %s: %v\n", dest, err)
		return
	}
	if !silent {
		fmt.Fprintf(os.Stderr, "\n[+] Tree log saved: %s\n", dest)
	}
}
