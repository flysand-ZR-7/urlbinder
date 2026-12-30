// urlbinder extracts endpoints and files from JS, HTML, source maps, robots.txt,
// and sitemap.xml, then binds each to a canonical full URL within strict scope.
package main

import (
	"bufio"
	"context"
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
var Version = "2.5.0"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var (
		one                = flag.String("u", "", "single target URL (JS or HTML)")
		list               = flag.String("l", "", "file with one URL per line (use '-' for stdin)")
		localFile          = flag.String("f", "", "parse a local JS/HTML/.map/robots/sitemap file offline (use '-' for stdin)")
		srcURL             = flag.String("src", "", "original source URL for binding paths extracted from -f")
		outFile            = flag.String("o", "", "save output to file")
		treeFile           = flag.String("tree", "", "custom path for discovery tree log file (auto-created on every run by default)")
		noTree             = flag.Bool("no-tree", false, "disable automatic discovery tree log file creation")
		printTree          = flag.Bool("print-tree", false, "print the discovery tree to stdout")
		depth              = flag.Int("d", 0, "follow discovered in-scope JS N levels deep")
		threads            = flag.Int("c", 5, "concurrent requests")
		rate               = flag.Int("rl", 10, "max requests per second (0 = unlimited)")
		timeout            = flag.Duration("timeout", 20*time.Second, "per-request HTTP timeout")
		maxSizeMB          = flag.Int64("max-size", 30, "max response body size in MiB")
		base               = flag.String("base", "", "base URL for relative API paths like api/v1/x")
		originFlag         = flag.String("origin", "", "app origin URL for binding root-relative API/app routes when scanning CDN JS (e.g. https://target.tld)")
		proxyURL           = flag.String("proxy", "", "HTTP/SOCKS proxy URL (e.g. http://127.0.0.1:8080)")
		userAgent          = flag.String("ua", scope.DefaultUserAgent, "custom User-Agent header")
		silent             = flag.Bool("silent", false, "print only bound URLs (clean for piping)")
		jsonl              = flag.Bool("jsonl", false, "output JSON Lines with source, category, and metadata")
		tags               = flag.Bool("tags", false, "display category tags next to bound URLs")
		catFilter          = flag.String("cat", "", "filter output by comma-separated categories (api,js,sourcemap,config,asset,document,url,other)")
		matchCodesFlag     = flag.String("mc", "", "filter probed output to comma-separated HTTP status codes (e.g. 200,201,301,302,401,403)")
		onlyInScope        = flag.Bool("in-scope", false, "emit only in-scope bound URLs")
		insecure           = flag.Bool("k", false, "skip TLS certificate verification")
		allowSubs          = flag.Bool("subs", false, "include subdomains of target hosts in scope")
		allowOOSRedirects  = flag.Bool("follow-oos", false, "allow redirects to out-of-scope hosts (headers still stripped)")
		noRedirects        = flag.Bool("no-redirects", false, "skip HTTP 3xx redirects instead of following them (HTTP 200 only)")
		noDedup            = flag.Bool("no-dedup", false, "disable SHA-256 duplicate response body deduplication (dedup is ON by default)")
		extraScope         = flag.String("scope", "", "additional in-scope hosts (comma-separated)")
		headerHosts        = flag.String("header-host", "", "bind plain -H headers to these comma-separated hosts")
		allowGlobalHeaders = flag.Bool("allow-global-headers", false, "allow sending sensitive -H headers to multiple hosts")
		sourceMaps         = flag.Bool("sourcemaps", false, "fetch and parse discovered in-scope .map source maps")
		robots             = flag.Bool("robots", false, "fetch robots.txt and sitemap.xml for in-scope origins")
		probe              = flag.Bool("probe", false, "probe discovered in-scope URLs for live HTTP status codes")
		verbose            = flag.Bool("v", false, "verbose diagnostics on stderr")
		showVersion        = flag.Bool("version", false, "print version and exit")
		hdrs               multiFlag
		inscopeFlags       multiFlag
	)
	flag.Var(&hdrs, "H", "custom header 'Name: value' or host-bound 'host.tld|Name: value' (repeatable)")
	flag.Var(&inscopeFlags, "inscope", "only scan/fetch/crawl/probe hosts containing these comma-separated words (e.g. --inscope groww,assets; repeatable)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "urlbinder v%s — extract JS/HTML endpoints & bind to canonical URLs\n\n", Version)
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  urlbinder -u https://target.tld/app/assets/index.js\n")
		fmt.Fprintf(os.Stderr, "  urlbinder -f index.js -src https://target.tld/app/assets/index.js -o bound.txt\n")
		fmt.Fprintf(os.Stderr, "  urlbinder -l urls.txt -d 2 -sourcemaps -robots -o bound.txt\n")
		fmt.Fprintf(os.Stderr, "  cat urls.txt | urlbinder -silent | httpx -sc -cl\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if *showVersion {
		fmt.Printf("urlbinder v%s\n", Version)
		return
	}

	cats, err := output.ParseCategories(*catFilter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	matchCodes, err := output.ParseStatusCodes(*matchCodesFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	if len(matchCodes) > 0 && !*probe {
		*probe = true
	}

	var appOrigin *url.URL
	if rawOrigin := strings.TrimSpace(*originFlag); rawOrigin != "" {
		u, err := url.Parse(rawOrigin)
		if err != nil || (strings.ToLower(u.Scheme) != "http" && strings.ToLower(u.Scheme) != "https") || u.Host == "" {
			fmt.Fprintf(os.Stderr, "[!] invalid -origin URL %q: expected http:// or https:// URL\n", rawOrigin)
			os.Exit(1)
		}
		appOrigin = u
	}

	extraHosts := splitCSV(*extraScope)
	if appOrigin != nil {
		extraHosts = append(extraHosts, appOrigin.Host)
	}
	var scopeKeywords []string
	for _, rawKW := range inscopeFlags {
		scopeKeywords = append(scopeKeywords, splitCSV(rawKW)...)
	}

	maxBytes := *maxSizeMB << 20
	if maxBytes <= 0 {
		maxBytes = 30 << 20
	}

	entryFilter := buildTreeFilter(cats, matchCodes, *onlyInScope)

	// Offline local file mode (-f <file> -src <url>): zero network requests.
	if strings.TrimSpace(*localFile) != "" {
		effectiveSrc := strings.TrimSpace(*srcURL)
		if effectiveSrc == "" {
			effectiveSrc = strings.TrimSpace(*one)
		}
		if effectiveSrc == "" {
			fmt.Fprintf(os.Stderr, "[!] -f requires -src <url> (or -u <url>) so extracted paths can be bound to the target origin\n")
			os.Exit(1)
		}
		pol, err := scope.NewPolicy(scope.Config{
			TargetURLs:      []string{effectiveSrc},
			ExtraScopeHosts: extraHosts,
			ScopeKeywords:   scopeKeywords,
			AllowSubdomains: *allowSubs,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		res, err := runOfflineFile(*localFile, effectiveSrc, *base, appOrigin, maxBytes, pol, os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		if err := output.Write(os.Stdout, res.RawPaths, res.Findings, output.Options{
			Silent:      *silent,
			JSONL:       *jsonl,
			OutFile:     *outFile,
			Categories:  cats,
			OnlyInScope: *onlyInScope,
			ShowTags:    *tags,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		originStr := ""
		if appOrigin != nil {
			originStr = appOrigin.String()
		}
		label := filepath.Base(*localFile)
		if *localFile == "-" {
			if u, err := url.Parse(effectiveSrc); err == nil && u.Hostname() != "" {
				label = u.Hostname()
			} else {
				label = "stdin"
			}
		}
		rep := tree.Report{
			Version:      Version,
			GeneratedAt:  time.Now(),
			InputDesc:    fmt.Sprintf("-f %s (src: %s)", *localFile, effectiveSrc),
			ScopeHosts:   pol.ScopeHosts(),
			Origin:       originStr,
			MaxDepth:     0,
			DepthReached: 0,
			TotalBound:   len(res.Findings),
			TotalCrawled: res.TotalCrawled,
			Roots:        res.TreeRoots,
		}
		emitTree(rep, *treeFile, *outFile, label, *noTree, *printTree, *silent, entryFilter)
		return
	}

	targets, err := readTargets(*one, *list, os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	pol, err := scope.NewPolicy(scope.Config{
		TargetURLs:         targets,
		ExtraScopeHosts:    extraHosts,
		ScopeKeywords:      scopeKeywords,
		AllowSubdomains:    *allowSubs,
		AllowOOSRedirects:  *allowOOSRedirects,
		RawHeaders:         hdrs,
		HeaderHosts:        splitCSV(*headerHosts),
		AllowGlobalHeaders: *allowGlobalHeaders,
		UserAgent:          *userAgent,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	cr, err := crawler.New(crawler.Config{
		Policy:       pol,
		Depth:        *depth,
		Threads:      *threads,
		RateLimit:    *rate,
		Timeout:      *timeout,
		MaxBodyBytes: maxBytes,
		BaseURL:      *base,
		Origin:       appOrigin,
		Insecure:     *insecure,
		ProxyURL:     *proxyURL,
		SourceMaps:   *sourceMaps,
		Robots:       *robots,
		Probe:        *probe,
		NoDedup:      *noDedup,
		NoRedirects:  *noRedirects,
		Silent:       *silent,
		Verbose:      *verbose,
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
		Silent:      *silent,
		JSONL:       *jsonl,
		OutFile:     *outFile,
		Categories:  cats,
		MatchCodes:  matchCodes,
		OnlyInScope: *onlyInScope,
		ShowTags:    *tags,
		Probed:      *probe,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	originStr := ""
	if appOrigin != nil {
		originStr = appOrigin.String()
	}
	inputDesc, label := describeInput(*one, *list, targets)
	rep := tree.Report{
		Version:          Version,
		GeneratedAt:      time.Now(),
		InputDesc:        inputDesc,
		ScopeHosts:       pol.ScopeHosts(),
		Origin:           originStr,
		MaxDepth:         *depth,
		DepthReached:     res.DepthReached,
		TotalBound:       len(res.Findings),
		TotalCrawled:     res.TotalCrawled,
		SkippedDuplicate: res.SkippedDuplicate,
		Roots:            res.TreeRoots,
	}
	emitTree(rep, *treeFile, *outFile, label, *noTree, *printTree, *silent, entryFilter)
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
		line := strings.TrimSpace(sc.Text())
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
		if u, err := url.Parse(strings.TrimSpace(one)); err == nil && u.Hostname() != "" {
			label = u.Hostname()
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
		if u, err := url.Parse(strings.TrimSpace(t)); err == nil && u.Hostname() != "" {
			return u.Hostname()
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
