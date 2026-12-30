// Package tree builds and renders hierarchical discovery tree log files showing
// every scanned URL or local file, its crawl depth, discovered child JS/source-
// map/sitemap nodes, and every raw-path -> bound-URL mapping collected from it.
package tree

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/flysand-ZR-7/urlbinder/internal/filter"
)

// NodeKind identifies how a tree node was discovered or loaded.
type NodeKind string

const (
	KindSeed      NodeKind = "seed"
	KindJS        NodeKind = "js"
	KindSourceMap NodeKind = "sourcemap"
	KindRobots    NodeKind = "robots"
	KindSitemap   NodeKind = "sitemap"
	KindOffline   NodeKind = "offline"
)

// Entry represents one extracted endpoint/path found inside a Node.
type Entry struct {
	RawPath  string
	BoundURL string
	Category filter.Category
	InScope  bool
	Status   int
}

// Node represents a fetched URL or offline file in the discovery tree.
type Node struct {
	ID        string // canonical URL or offline identifier
	Display   string // human-readable label (URL or local file label)
	RawRef    string // raw path that led from parent to this child (empty for roots)
	SourceURL string // bound source URL (for offline -f mode)
	Kind      NodeKind
	Depth     int
	DocBase   string
	Error     string
	Skipped   string
	Entries   []Entry
	Children  []*Node
}

// Report contains run-level metadata plus all root discovery trees.
type Report struct {
	Version          string
	GeneratedAt      time.Time
	InputDesc        string
	ScopeHosts       []string
	Origin           string
	MaxDepth         int
	DepthReached     int
	TotalBound       int
	TotalCrawled     int
	SkippedDuplicate int
	Roots            []*Node
}

// Render formats a Report into a deterministic, human-readable box-drawing tree.
// If entryFilter is non-nil, leaf entries that do not match it are omitted while
// crawled parent/child structure is preserved.
func Render(r Report, entryFilter func(Entry) bool) string {
	var sb strings.Builder

	ts := r.GeneratedAt
	if ts.IsZero() {
		ts = time.Now()
	}

	sb.WriteString(fmt.Sprintf("urlbinder v%s — Discovery Tree Log\n", r.Version))
	sb.WriteString(fmt.Sprintf("Generated : %s\n", ts.Format(time.RFC3339)))
	if r.InputDesc != "" {
		sb.WriteString(fmt.Sprintf("Input     : %s\n", r.InputDesc))
	}
	if len(r.ScopeHosts) > 0 {
		hosts := append([]string(nil), r.ScopeHosts...)
		sort.Strings(hosts)
		sb.WriteString(fmt.Sprintf("Scope     : %s\n", strings.Join(hosts, ", ")))
	}
	if r.Origin != "" {
		sb.WriteString(fmt.Sprintf("Origin    : %s\n", r.Origin))
	}
	sb.WriteString(fmt.Sprintf("Depth     : max=%d | reached=%d\n", r.MaxDepth, r.DepthReached))
	if r.SkippedDuplicate > 0 {
		sb.WriteString(fmt.Sprintf("Summary   : %d bound URLs | %d nodes scanned | %d duplicate responses skipped\n", r.TotalBound, r.TotalCrawled, r.SkippedDuplicate))
	} else {
		sb.WriteString(fmt.Sprintf("Summary   : %d bound URLs | %d nodes scanned\n", r.TotalBound, r.TotalCrawled))
	}
	sb.WriteString(strings.Repeat("=", 76) + "\n")

	if len(r.Roots) == 0 {
		sb.WriteString("\n(no targets scanned)\n")
		return sb.String()
	}

	// Index all crawled nodes so back-references/cross-links can be annotated cleanly.
	crawledInfo := make(map[string]*Node)
	var indexNode func(n *Node)
	indexNode = func(n *Node) {
		if n == nil {
			return
		}
		if _, exists := crawledInfo[n.ID]; exists {
			return
		}
		crawledInfo[n.ID] = n
		for _, ch := range n.Children {
			indexNode(ch)
		}
	}
	for _, root := range r.Roots {
		indexNode(root)
	}

	roots := append([]*Node(nil), r.Roots...)
	sortNodes(roots)

	visited := make(map[string]bool)
	for _, root := range roots {
		sb.WriteString("\n")
		renderRoot(&sb, root, crawledInfo, visited, entryFilter)
	}
	return sb.String()
}

func renderRoot(sb *strings.Builder, n *Node, crawledInfo map[string]*Node, visited map[string]bool, entryFilter func(Entry) bool) {
	sb.WriteString(formatNodeHeader(n, true))
	sb.WriteString("\n")
	visited[n.ID] = true
	renderChildrenAndEntries(sb, n, "", crawledInfo, visited, entryFilter)
}

func renderChildrenAndEntries(sb *strings.Builder, n *Node, prefix string, crawledInfo map[string]*Node, visited map[string]bool, entryFilter func(Entry) bool) {
	// Map child IDs so we don't duplicate a direct child both as a crawled subtree and a plain leaf.
	childIDs := make(map[string]bool, len(n.Children))
	children := append([]*Node(nil), n.Children...)
	sortNodes(children)
	for _, ch := range children {
		childIDs[ch.ID] = true
	}

	// Collect and sort leaf entries (excluding direct child subtrees rendered below).
	var leaves []Entry
	for _, e := range n.Entries {
		if childIDs[stripFragment(e.BoundURL)] || childIDs[e.BoundURL] {
			continue
		}
		if entryFilter != nil && !entryFilter(e) {
			continue
		}
		leaves = append(leaves, e)
	}
	sortEntries(leaves)

	totalItems := len(children) + len(leaves)
	if totalItems == 0 {
		if n.Error == "" && n.Skipped == "" {
			sb.WriteString(prefix + "└── (no endpoints collected)\n")
		}
		return
	}

	idx := 0
	for _, ch := range children {
		idx++
		isLast := idx == totalItems
		branch, nextPrefix := treeConnectors(prefix, isLast)

		if visited[ch.ID] {
			sb.WriteString(branch + formatNodeHeader(ch, false) + " [already expanded above]\n")
			continue
		}
		visited[ch.ID] = true
		sb.WriteString(branch + formatNodeHeader(ch, false) + "\n")
		renderChildrenAndEntries(sb, ch, nextPrefix, crawledInfo, visited, entryFilter)
	}

	for _, e := range leaves {
		idx++
		isLast := idx == totalItems
		branch, _ := treeConnectors(prefix, isLast)
		sb.WriteString(branch + formatEntry(e, crawledInfo) + "\n")
	}
}

func formatNodeHeader(n *Node, isRoot bool) string {
	var badge string
	switch n.Kind {
	case KindOffline:
		badge = "[depth 0 | offline]"
	case KindSourceMap:
		badge = fmt.Sprintf("[depth %d | sourcemap]", n.Depth)
	case KindRobots:
		badge = "[aux | robots.txt]"
	case KindSitemap:
		badge = "[aux | sitemap]"
	default:
		badge = fmt.Sprintf("[depth %d]", n.Depth)
	}

	label := n.Display
	if label == "" {
		label = n.ID
	}

	var b strings.Builder
	b.WriteString(badge)
	b.WriteString(" ")
	if !isRoot && n.RawRef != "" && n.RawRef != label {
		b.WriteString(n.RawRef)
		b.WriteString(" -> ")
	}
	b.WriteString(label)

	if n.Kind == KindOffline && n.SourceURL != "" {
		b.WriteString(fmt.Sprintf(" (bound to %s)", n.SourceURL))
	}
	if n.DocBase != "" {
		b.WriteString(fmt.Sprintf(" (<base href=%q>)", n.DocBase))
	}
	if n.Error != "" {
		b.WriteString(fmt.Sprintf(" [ERROR: %s]", n.Error))
	} else if n.Skipped != "" {
		b.WriteString(fmt.Sprintf(" [SKIPPED: %s]", n.Skipped))
	} else {
		b.WriteString(fmt.Sprintf(" (%d paths)", len(n.Entries)))
	}
	return b.String()
}

func formatEntry(e Entry, crawledInfo map[string]*Node) string {
	var b strings.Builder
	cat := string(e.Category)
	if cat == "" {
		cat = "other"
	}
	b.WriteString(fmt.Sprintf("[%-9s] ", cat))
	if e.RawPath != "" && e.RawPath != e.BoundURL {
		b.WriteString(e.RawPath)
		b.WriteString(" -> ")
	}
	b.WriteString(e.BoundURL)

	var tags []string
	if e.Status > 0 {
		tags = append(tags, fmt.Sprintf("%d", e.Status))
	}
	if !e.InScope {
		tags = append(tags, "OOS")
	}
	if refNode, ok := crawledInfo[stripFragment(e.BoundURL)]; ok {
		tags = append(tags, fmt.Sprintf("crawled @ depth %d", refNode.Depth))
	}
	if len(tags) > 0 {
		b.WriteString("  [" + strings.Join(tags, " | ") + "]")
	}
	return b.String()
}

func treeConnectors(prefix string, isLast bool) (branch string, nextPrefix string) {
	if isLast {
		return prefix + "└── ", prefix + "    "
	}
	return prefix + "├── ", prefix + "│   "
}

func sortNodes(nodes []*Node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Kind != nodes[j].Kind {
			return kindOrder(nodes[i].Kind) < kindOrder(nodes[j].Kind)
		}
		if nodes[i].Depth != nodes[j].Depth {
			return nodes[i].Depth < nodes[j].Depth
		}
		return nodes[i].ID < nodes[j].ID
	})
}

func kindOrder(k NodeKind) int {
	switch k {
	case KindSeed, KindOffline:
		return 0
	case KindJS:
		return 1
	case KindSourceMap:
		return 2
	case KindRobots:
		return 3
	case KindSitemap:
		return 4
	default:
		return 5
	}
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return entries[i].Category < entries[j].Category
		}
		if entries[i].BoundURL != entries[j].BoundURL {
			return entries[i].BoundURL < entries[j].BoundURL
		}
		return entries[i].RawPath < entries[j].RawPath
	})
}

func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// DefaultFilename builds a clean, filesystem-safe tree log filename.
// If outFile is provided (e.g. "collection.txt"), it derives "collection.tree.log".
// Otherwise it generates "urlbinder_<label>_<YYYYMMDD-HHMMSS>.tree.log".
func DefaultFilename(outFile, label string, now time.Time) string {
	if strings.TrimSpace(outFile) != "" {
		ext := filepath.Ext(outFile)
		base := strings.TrimSuffix(outFile, ext)
		if base == "" {
			base = outFile
		}
		return base + ".tree.log"
	}
	safe := sanitizeFilename(label)
	if safe == "" {
		safe = "scan"
	}
	if now.IsZero() {
		now = time.Now()
	}
	return fmt.Sprintf("urlbinder_%s_%s.tree.log", safe, now.Format("20060102-150405"))
}

// WriteFile renders r and writes it to path with 0600 permissions.
func WriteFile(path string, r Report, entryFilter func(Entry) bool) error {
	content := Render(r, entryFilter)
	return os.WriteFile(path, []byte(content), 0o600)
}

func sanitizeFilename(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._-")
}
