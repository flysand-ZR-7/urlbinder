// Package crawler fetches targets concurrently with rate limiting, strict scope
// enforcement, recursive JS/source-map discovery, robots/sitemap harvesting,
// and optional in-scope live status probing.
package crawler

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/flysand-ZR-7/urlbinder/internal/binder"
	"github.com/flysand-ZR-7/urlbinder/internal/extractor"
	"github.com/flysand-ZR-7/urlbinder/internal/filter"
	"github.com/flysand-ZR-7/urlbinder/internal/output"
	"github.com/flysand-ZR-7/urlbinder/internal/scope"
	"github.com/flysand-ZR-7/urlbinder/internal/tree"
)

const maxSitemapsPerRun = 20

// Config controls crawler execution.
type Config struct {
	Policy       *scope.Policy
	Depth        int
	Threads      int
	RateLimit    int // requests per second (0 = unlimited)
	Timeout      time.Duration
	MaxBodyBytes int64
	BaseURL      string
	Origin       *url.URL
	Insecure     bool
	ProxyURL     string
	SourceMaps   bool
	Robots       bool
	Probe        bool
	Silent       bool
	Verbose      bool
	ErrWriter    io.Writer
}

// RunResult holds all deduplicated raw paths, bound findings, and the
// hierarchical discovery tree from a run.
type RunResult struct {
	RawPaths     []string
	Findings     []output.Finding
	TreeRoots    []*tree.Node
	DepthReached int
	TotalCrawled int
}

type crawlItem struct {
	url  string
	node *tree.Node
}

// Crawler executes bounded HTTP fetching, extraction, and probing.
type Crawler struct {
	cfg    Config
	client *http.Client
	tokens chan struct{}
	stopRL func()
}

// New constructs a Crawler with a tuned HTTP transport, scope-enforced redirect
// policy, and leak-free token-bucket rate limiter.
func New(cfg Config) (*Crawler, error) {
	if cfg.Threads < 1 {
		cfg.Threads = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 30 << 20 // 30 MiB
	}
	if cfg.ErrWriter == nil {
		cfg.ErrWriter = io.Discard
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: cfg.Insecure}
	tr.MaxIdleConns = cfg.Threads * 2
	tr.MaxIdleConnsPerHost = cfg.Threads
	tr.MaxConnsPerHost = cfg.Threads

	if strings.TrimSpace(cfg.ProxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", cfg.ProxyURL, err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}

	client := &http.Client{
		Timeout:       cfg.Timeout,
		Transport:     tr,
		CheckRedirect: cfg.Policy.CheckRedirect,
	}

	c := &Crawler{
		cfg:    cfg,
		client: client,
		stopRL: func() {},
	}

	if cfg.RateLimit > 0 {
		interval := time.Second / time.Duration(cfg.RateLimit)
		if interval <= 0 {
			interval = time.Nanosecond
		}
		tokens := make(chan struct{}, 1)
		tokens <- struct{}{} // allow first request immediately
		ticker := time.NewTicker(interval)
		done := make(chan struct{})
		var once sync.Once
		go func() {
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					select {
					case tokens <- struct{}{}:
					default:
					}
				}
			}
		}()
		c.tokens = tokens
		c.stopRL = func() {
			once.Do(func() { close(done) })
		}
	}

	return c, nil
}

// Close releases background rate-limiter resources and idle HTTP connections.
func (c *Crawler) Close() {
	c.stopRL()
	if tr, ok := c.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (c *Crawler) waitRate(ctx context.Context) error {
	if c.tokens == nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.tokens:
		return nil
	}
}

type fetchResponse struct {
	body        []byte
	contentType string
	finalURL    *url.URL
	headers     http.Header
	truncated   bool
}

func (c *Crawler) fetch(ctx context.Context, rawURL string) (*fetchResponse, error) {
	if err := c.waitRate(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	c.cfg.Policy.ApplyHeaders(req)

	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode >= 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		switch res.StatusCode {
		case http.StatusForbidden:
			return nil, fmt.Errorf("HTTP 403 (blocked by WAF/CDN or missing session — try -H \"Cookie: ...\", -H \"Referer: ...\", -ua, -proxy, or save locally and run -f <file> -src <url>)")
		case http.StatusUnauthorized:
			return nil, fmt.Errorf("HTTP 401 (authentication required — pass -H \"Authorization: ...\" or -H \"Cookie: ...\")")
		default:
			return nil, fmt.Errorf("HTTP %d", res.StatusCode)
		}
	}

	limited := io.LimitReader(res.Body, c.cfg.MaxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	truncated := false
	if int64(len(body)) > c.cfg.MaxBodyBytes {
		body = body[:c.cfg.MaxBodyBytes]
		truncated = true
	}

	return &fetchResponse{
		body:        body,
		contentType: res.Header.Get("Content-Type"),
		finalURL:    res.Request.URL,
		headers:     res.Header.Clone(),
		truncated:   truncated,
	}, nil
}

// Run fetches all seed targets, recursively follows in-scope JS (up to Depth),
// optionally harvests source maps and robots.txt/sitemap.xml, and optionally
// probes discovered in-scope URLs for live HTTP status codes.
func (c *Crawler) Run(ctx context.Context, seeds []string) RunResult {
	var (
		mu              sync.Mutex
		paths           []string
		findings        []output.Finding
		seenPath        = make(map[string]bool)
		seenFull        = make(map[string]bool)
		seenCrawl       = make(map[string]bool)
		seenSourceMap   = make(map[string]bool)
		seenSitemap     = make(map[string]bool)
		sitemapCount    = 0
		queue           []crawlItem
		extraQueue      []crawlItem
		treeRoots       []*tree.Node
		robotsByOrigin  = make(map[string]*tree.Node)
		originsForRobot = make(map[string]bool)
		warnedCDN       = make(map[string]bool)
		skippedTempl    = 0
		skippedOOS      = 0
		depthReached    = 0
		totalCrawled    = 0
	)

	for _, raw := range seeds {
		clean := binder.StripFragment(strings.TrimSpace(raw))
		if clean == "" {
			continue
		}
		if filter.HasTemplatePlaceholder(clean) {
			skippedTempl++
			continue
		}
		u, err := url.Parse(clean)
		if err != nil || !c.cfg.Policy.InScope(u) {
			skippedOOS++
			if c.cfg.Verbose {
				c.logErr("[!] skipping out-of-scope or invalid target: %s\n", raw)
			}
			continue
		}
		if c.cfg.Origin == nil && !warnedCDN[u.Host] && binder.LooksLikeCDNHost(u.Hostname()) {
			warnedCDN[u.Host] = true
			if suggested := binder.SuggestAppOrigin(u.Scheme, u.Hostname()); suggested != "" {
				c.logErr("[*] hint: %s looks like a CDN/static host; pass -origin %s to bind app/API routes to the main site\n", u.Hostname(), suggested)
			} else {
				c.logErr("[*] hint: %s looks like a CDN/static host; pass -origin https://<app-host> to bind app/API routes to the main site\n", u.Hostname())
			}
		}
		if !seenCrawl[clean] {
			seenCrawl[clean] = true
			rootNode := &tree.Node{
				ID:      clean,
				Display: clean,
				Kind:    tree.KindSeed,
				Depth:   0,
			}
			treeRoots = append(treeRoots, rootNode)
			queue = append(queue, crawlItem{url: clean, node: rootNode})
		}
		if c.cfg.Robots {
			orig := binder.CanonicalOrigin(u)
			if !originsForRobot[orig] {
				originsForRobot[orig] = true
				robotsURL := orig + "/robots.txt"
				if !seenCrawl[robotsURL] {
					seenCrawl[robotsURL] = true
					robotsNode := &tree.Node{
						ID:      robotsURL,
						Display: robotsURL,
						Kind:    tree.KindRobots,
						Depth:   0,
					}
					treeRoots = append(treeRoots, robotsNode)
					robotsByOrigin[orig] = robotsNode
					extraQueue = append(extraQueue, crawlItem{url: robotsURL, node: robotsNode})
				}
			}
		}
	}
	if skippedTempl > 0 {
		c.logErr("[*] skipped %d templated seed URLs containing unresolved placeholders ({param}/{slug}/[id]/:param)\n", skippedTempl)
	}
	if skippedOOS > 0 {
		if kws := c.cfg.Policy.ScopeKeywords(); len(kws) > 0 {
			c.logErr("[*] skipped %d out-of-scope seed URLs not matching --inscope (%s)\n", skippedOOS, strings.Join(kws, ", "))
		} else {
			c.logErr("[*] skipped %d invalid or out-of-scope seed URLs\n", skippedOOS)
		}
	}

	recordPath := func(raw string, src *url.URL, docBase, assetBase *url.URL, forceCategory filter.Category, depth int) (norm, full string, cat filter.Category, inScope, ok bool) {
		norm = filter.Normalize(raw)
		if !filter.IsEndpoint(norm) {
			return "", "", "", false, false
		}
		if !seenPath[norm] {
			seenPath[norm] = true
			paths = append(paths, norm)
		}
		full = binder.Bind(src, norm, binder.Options{
			BaseURL:   c.cfg.BaseURL,
			Origin:    c.cfg.Origin,
			DocBase:   docBase,
			AssetBase: assetBase,
		})
		cat = forceCategory
		if cat == "" {
			cat = filter.Classify(full)
			if cat == filter.CategoryOther || cat == filter.CategoryURL {
				if pCat := filter.Classify(norm); pCat != filter.CategoryOther && pCat != filter.CategoryURL {
					cat = pCat
				}
			}
		}
		if u, err := url.Parse(full); err == nil {
			inScope = c.cfg.Policy.InScope(u)
		}
		if !seenFull[full] {
			seenFull[full] = true
			findings = append(findings, output.Finding{
				URL:      full,
				RawPath:  norm,
				Source:   src.String(),
				Category: cat,
				Depth:    depth,
				InScope:  inScope,
			})
		}
		return norm, full, cat, inScope, true
	}

	processBatch := func(items []crawlItem, allowNextJS bool) (nextJS []crawlItem, nextAux []crawlItem) {
		var wg sync.WaitGroup
		sem := make(chan struct{}, c.cfg.Threads)
	batchLoop:
		for _, item := range items {
			if ctx.Err() != nil {
				break batchLoop
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				break batchLoop
			}
			wg.Add(1)
			go func(item crawlItem) {
				defer func() {
					<-sem
					wg.Done()
				}()

				resp, err := c.fetch(ctx, item.url)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						c.logErr("[!] %s: %v\n", item.url, err)
					}
					mu.Lock()
					totalCrawled++
					item.node.Error = err.Error()
					mu.Unlock()
					return
				}
				if resp.truncated && c.cfg.Verbose {
					c.logErr("[*] %s: response truncated at %d bytes\n", item.url, c.cfg.MaxBodyBytes)
				}

				ext := extractor.Extract(resp.body, resp.contentType, resp.finalURL)
				headerMaps := extractor.SourceMapHeaders(resp.headers)
				allMaps := append(ext.SourceMaps, headerMaps...)

				mu.Lock()
				defer mu.Unlock()

				totalCrawled++
				if (item.node.Kind == tree.KindSeed || item.node.Kind == tree.KindJS) && item.node.Depth > depthReached {
					depthReached = item.node.Depth
				}
				if ext.DocBase != nil {
					item.node.DocBase = ext.DocBase.String()
				}

				seenNodeBound := make(map[string]bool)

				for _, p := range ext.Paths {
					norm, full, cat, inScope, ok := recordPath(p, resp.finalURL, ext.DocBase, ext.AssetBase, "", item.node.Depth)
					if !ok || full == "" {
						continue
					}
					if !seenNodeBound[full] {
						seenNodeBound[full] = true
						item.node.Entries = append(item.node.Entries, tree.Entry{
							RawPath:  norm,
							BoundURL: full,
							Category: cat,
							InScope:  inScope,
						})
					}
					if !allowNextJS {
						continue
					}
					if shouldCrawlJS(full, c.cfg.Policy) {
						crawlURL := binder.StripFragment(full)
						if !seenCrawl[crawlURL] {
							seenCrawl[crawlURL] = true
							child := &tree.Node{
								ID:      crawlURL,
								Display: crawlURL,
								RawRef:  norm,
								Kind:    tree.KindJS,
								Depth:   item.node.Depth + 1,
							}
							item.node.Children = append(item.node.Children, child)
							nextJS = append(nextJS, crawlItem{url: crawlURL, node: child})
						}
					}
				}

				// Queue discovered source maps when -sourcemaps is enabled.
				for _, sm := range allMaps {
					smFull := binder.Bind(resp.finalURL, sm, binder.Options{
						BaseURL:   c.cfg.BaseURL,
						Origin:    c.cfg.Origin,
						DocBase:   ext.DocBase,
						AssetBase: ext.AssetBase,
					})
					if smFull == "" || filter.HasTemplatePlaceholder(smFull) {
						continue
					}
					norm, full, cat, inScope, ok := recordPath(sm, resp.finalURL, ext.DocBase, ext.AssetBase, filter.CategorySourceMap, item.node.Depth)
					if ok && !seenNodeBound[full] {
						seenNodeBound[full] = true
						item.node.Entries = append(item.node.Entries, tree.Entry{
							RawPath:  norm,
							BoundURL: full,
							Category: cat,
							InScope:  inScope,
						})
					}
					if c.cfg.SourceMaps {
						u, err := url.Parse(smFull)
						crawlSM := binder.StripFragment(smFull)
						if err == nil && c.cfg.Policy.InScope(u) && !seenSourceMap[crawlSM] && !seenCrawl[crawlSM] {
							seenSourceMap[crawlSM] = true
							seenCrawl[crawlSM] = true
							smChild := &tree.Node{
								ID:      crawlSM,
								Display: crawlSM,
								RawRef:  sm,
								Kind:    tree.KindSourceMap,
								Depth:   item.node.Depth,
							}
							item.node.Children = append(item.node.Children, smChild)
							nextAux = append(nextAux, crawlItem{url: crawlSM, node: smChild})
						}
					}
				}

				// Queue discovered sitemaps when -robots is enabled.
				if c.cfg.Robots {
					for _, sm := range ext.Sitemaps {
						smFull := binder.Bind(resp.finalURL, sm, binder.Options{})
						u, err := url.Parse(smFull)
						crawlSM := binder.StripFragment(smFull)
						if err == nil && c.cfg.Policy.InScope(u) && !seenSitemap[crawlSM] && !seenCrawl[crawlSM] && sitemapCount < maxSitemapsPerRun {
							seenSitemap[crawlSM] = true
							seenCrawl[crawlSM] = true
							sitemapCount++
							sChild := &tree.Node{
								ID:      crawlSM,
								Display: crawlSM,
								RawRef:  sm,
								Kind:    tree.KindSitemap,
								Depth:   item.node.Depth,
							}
							item.node.Children = append(item.node.Children, sChild)
							nextAux = append(nextAux, crawlItem{url: crawlSM, node: sChild})
						}
					}
				}
			}(item)
		}
		wg.Wait()
		return nextJS, nextAux
	}

	// Main depth-limited crawl loop.
	var auxPending []crawlItem
	auxPending = append(auxPending, extraQueue...)

	for level := 0; level <= c.cfg.Depth && len(queue) > 0; level++ {
		if ctx.Err() != nil {
			break
		}
		nextJS, nextAux := processBatch(queue, level < c.cfg.Depth)
		queue = nextJS
		auxPending = append(auxPending, nextAux...)
	}

	// Process auxiliary fetches (robots.txt, sitemaps, source maps) up to 3 hops
	// (e.g. robots.txt -> sitemap index -> child sitemap).
	for hop := 0; hop < 3 && len(auxPending) > 0; hop++ {
		if ctx.Err() != nil {
			break
		}
		_, nextAux := processBatch(auxPending, false)
		auxPending = nextAux
	}

	// If -robots was enabled and no sitemap was declared in robots.txt, try
	// /sitemap.xml once per origin.
	if c.cfg.Robots && ctx.Err() == nil {
		var fallbackSitemaps []crawlItem
		for orig := range originsForRobot {
			smURL := orig + "/sitemap.xml"
			if !seenSitemap[smURL] && !seenCrawl[smURL] && sitemapCount < maxSitemapsPerRun {
				seenSitemap[smURL] = true
				seenCrawl[smURL] = true
				sitemapCount++
				sNode := &tree.Node{
					ID:      smURL,
					Display: smURL,
					Kind:    tree.KindSitemap,
					Depth:   0,
				}
				if rn, ok := robotsByOrigin[orig]; ok {
					rn.Children = append(rn.Children, sNode)
				} else {
					treeRoots = append(treeRoots, sNode)
				}
				fallbackSitemaps = append(fallbackSitemaps, crawlItem{url: smURL, node: sNode})
			}
		}
		if len(fallbackSitemaps) > 0 {
			_, more := processBatch(fallbackSitemaps, false)
			if len(more) > 0 && ctx.Err() == nil {
				processBatch(more, false)
			}
		}
	}

	// Optional live status check on discovered in-scope URLs.
	if c.cfg.Probe && ctx.Err() == nil && len(findings) > 0 {
		c.probeFindings(ctx, findings)
		statusByURL := make(map[string]int, len(findings))
		for _, f := range findings {
			if f.Status > 0 {
				statusByURL[f.URL] = f.Status
			}
		}
		for _, root := range treeRoots {
			propagateStatuses(root, statusByURL)
		}
	}

	return RunResult{
		RawPaths:     paths,
		Findings:     findings,
		TreeRoots:    treeRoots,
		DepthReached: depthReached,
		TotalCrawled: totalCrawled,
	}
}

func propagateStatuses(n *tree.Node, statusByURL map[string]int) {
	if n == nil {
		return
	}
	for i := range n.Entries {
		if st, ok := statusByURL[n.Entries[i].BoundURL]; ok {
			n.Entries[i].Status = st
		}
	}
	for _, ch := range n.Children {
		propagateStatuses(ch, statusByURL)
	}
}

func (c *Crawler) probeFindings(ctx context.Context, findings []output.Finding) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, c.cfg.Threads)

probeLoop:
	for i := range findings {
		if ctx.Err() != nil {
			break probeLoop
		}
		// Never probe out-of-scope URLs or unresolved template placeholders.
		if !findings[i].InScope || filter.HasTemplatePlaceholder(findings[i].URL) {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break probeLoop
		}
		wg.Add(1)
		go func(idx int) {
			defer func() {
				<-sem
				wg.Done()
			}()
			status, cl, ct, err := c.probeOne(ctx, findings[idx].URL)
			if err != nil {
				return
			}
			findings[idx].Status = status
			findings[idx].ContentLength = cl
			findings[idx].ContentType = ct
		}(i)
	}
	wg.Wait()
}

func (c *Crawler) probeOne(ctx context.Context, rawURL string) (int, int64, string, error) {
	status, cl, ct, err := c.doProbe(ctx, http.MethodHead, rawURL)
	if err != nil {
		return 0, 0, "", err
	}
	if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
		return c.doProbe(ctx, http.MethodGet, rawURL)
	}
	return status, cl, ct, nil
}

func (c *Crawler) doProbe(ctx context.Context, method, rawURL string) (int, int64, string, error) {
	if err := c.waitRate(ctx); err != nil {
		return 0, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, 0, "", err
	}
	c.cfg.Policy.ApplyHeaders(req)

	res, err := c.client.Do(req)
	if err != nil {
		return 0, 0, "", err
	}
	defer res.Body.Close()

	cl := res.ContentLength
	if method == http.MethodGet && cl < 0 {
		n, _ := io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		cl = n
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	}

	ct := res.Header.Get("Content-Type")
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return res.StatusCode, cl, ct, nil
}

func shouldCrawlJS(full string, pol *scope.Policy) bool {
	if filter.HasTemplatePlaceholder(full) {
		return false
	}
	u, err := url.Parse(full)
	if err != nil || !pol.InScope(u) {
		return false
	}
	p := strings.ToLower(u.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".cjs")
}

func (c *Crawler) logErr(format string, args ...any) {
	if c.cfg.Silent && !c.cfg.Verbose {
		return
	}
	fmt.Fprintf(c.cfg.ErrWriter, format, args...)
}
