package waap

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	reAccessLine = regexp.MustCompile(`^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^\s"]+)\s+HTTP/[0-9.]+"\s+(\d{3})`)
	reUUIDSeg    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reNumSeg     = regexp.MustCompile(`^\d+$`)
	reHexSeg     = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
)

// EndpointStat captures traffic & error ratios for one normalized API route.
type EndpointStat struct {
	Route       string  `json:"route"`
	Methods     []string `json:"methods"`
	Hits        int     `json:"hits"`
	Err4xx      int     `json:"err_4xx"`
	Err401_403  int     `json:"err_401_403"`
	Err404      int     `json:"err_404"`
	UniqueIPs   int     `json:"unique_ips"`
	UniqueIDs   int     `json:"unique_ids"`
	ShadowRisk  bool    `json:"shadow_risk,omitempty"`
}

// BOLAFinding flags an IP sequentially probing many distinct object IDs on an API route.
type BOLAFinding struct {
	IP          netip.Addr `json:"ip"`
	Route       string     `json:"route"`
	DistinctIDs int        `json:"distinct_ids"`
	Err4xx      int        `json:"err_4xx"`
	SamplePath  string     `json:"sample_path"`
}

// AnalysisReport summarizes discovered API inventory and potential OWASP API Top 10 abuse.
type AnalysisReport struct {
	LinesRead    int            `json:"lines_read"`
	APIEndpoints []EndpointStat `json:"api_endpoints"`
	BOLAFindings []BOLAFinding  `json:"bola_findings"`
}

// NormalizeRoute collapses numeric, UUID, and long hex path segments to `:id`/`:uuid`/`:hex`.
func NormalizeRoute(rawPath string) (route string, extractedID string, isAPI bool) {
	path := rawPath
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	if path == "" || !strings.HasPrefix(path, "/") {
		return path, "", false
	}
	lower := strings.ToLower(path)
	isAPI = strings.HasPrefix(lower, "/api/") ||
		strings.HasPrefix(lower, "/v1/") ||
		strings.HasPrefix(lower, "/v2/") ||
		strings.HasPrefix(lower, "/v3/") ||
		strings.HasPrefix(lower, "/graphql") ||
		strings.HasPrefix(lower, "/wp-json/")

	parts := strings.Split(path, "/")
	var ids []string
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		switch {
		case reUUIDSeg.MatchString(seg):
			ids = append(ids, seg)
			parts[i] = ":uuid"
		case reNumSeg.MatchString(seg):
			ids = append(ids, seg)
			parts[i] = ":id"
		case reHexSeg.MatchString(seg):
			ids = append(ids, seg)
			parts[i] = ":hex"
		}
	}
	return strings.Join(parts, "/"), strings.Join(ids, "/"), isAPI
}

// Analyzer builds an in-memory API inventory and flags BOLA/ID-enumeration patterns.
type Analyzer struct {
	bolaThreshold int
	endpoints     map[string]*epAccum
	bola          map[string]*bolaAccum // key: ip|route
	linesRead     int
}

type epAccum struct {
	stat epStatRaw
}

type epStatRaw struct {
	route      string
	methods    []string
	hits       int
	err4xx     int
	err401_403 int
	err404     int
	ips        map[netip.Addr]struct{}
	ids        map[string]struct{}
}

type bolaAccum struct {
	ip         netip.Addr
	route      string
	ids        map[string]struct{}
	err4xx     int
	samplePath string
}

// NewAnalyzer constructs a WAAP API Discovery & BOLA analyzer.
func NewAnalyzer(bolaIDThreshold int) *Analyzer {
	if bolaIDThreshold <= 0 {
		bolaIDThreshold = 5
	}
	return &Analyzer{
		bolaThreshold: bolaIDThreshold,
		endpoints:     make(map[string]*epAccum),
		bola:          make(map[string]*bolaAccum),
	}
}

// FeedLine inspects one standard access log line.
func (a *Analyzer) FeedLine(line string) {
	a.linesRead++
	m := reAccessLine.FindStringSubmatch(line)
	if len(m) != 5 {
		return
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		return
	}
	ip = ip.Unmap()
	method := m[2]
	rawPath := m[3]
	status, _ := strconv.Atoi(m[4])

	route, objID, isAPI := NormalizeRoute(rawPath)
	if !isAPI {
		return
	}
	ep, ok := a.endpoints[route]
	if !ok {
		ep = &epAccum{stat: epStatRaw{
			route: route,
			ips:   make(map[netip.Addr]struct{}),
			ids:   make(map[string]struct{}),
		}}
		a.endpoints[route] = ep
	}
	ep.stat.hits++
	if !slices.Contains(ep.stat.methods, method) {
		ep.stat.methods = append(ep.stat.methods, method)
	}
	ep.stat.ips[ip] = struct{}{}
	if status >= 400 && status < 500 {
		ep.stat.err4xx++
	}
	if status == 401 || status == 403 {
		ep.stat.err401_403++
	}
	if status == 404 {
		ep.stat.err404++
	}
	if objID != "" {
		ep.stat.ids[objID] = struct{}{}
		bkey := ip.String() + "|" + route
		ba, ok := a.bola[bkey]
		if !ok {
			ba = &bolaAccum{
				ip:         ip,
				route:      route,
				ids:        make(map[string]struct{}),
				samplePath: rawPath,
			}
			a.bola[bkey] = ba
		}
		ba.ids[objID] = struct{}{}
		if status >= 400 && status < 500 {
			ba.err4xx++
		}
	}
}

// Report returns sorted API inventory statistics and detected BOLA/ID-enumeration candidates.
func (a *Analyzer) Report() AnalysisReport {
	rep := AnalysisReport{LinesRead: a.linesRead}
	for _, ep := range a.endpoints {
		s := ep.stat
		sort.Strings(s.methods)
		// Shadow/deprecated risk heuristic: high 404 ratio or repeated 401/403 probing.
		shadow := s.hits >= 3 && (float64(s.err404)/float64(s.hits) >= 0.5 || float64(s.err401_403)/float64(s.hits) >= 0.6)
		rep.APIEndpoints = append(rep.APIEndpoints, EndpointStat{
			Route:      s.route,
			Methods:    s.methods,
			Hits:       s.hits,
			Err4xx:     s.err4xx,
			Err401_403: s.err401_403,
			Err404:     s.err404,
			UniqueIPs:  len(s.ips),
			UniqueIDs:  len(s.ids),
			ShadowRisk: shadow,
		})
	}
	sort.Slice(rep.APIEndpoints, func(i, j int) bool {
		if rep.APIEndpoints[i].Hits != rep.APIEndpoints[j].Hits {
			return rep.APIEndpoints[i].Hits > rep.APIEndpoints[j].Hits
		}
		return rep.APIEndpoints[i].Route < rep.APIEndpoints[j].Route
	})

	for _, ba := range a.bola {
		if len(ba.ids) >= a.bolaThreshold {
			rep.BOLAFindings = append(rep.BOLAFindings, BOLAFinding{
				IP:          ba.ip,
				Route:       ba.route,
				DistinctIDs: len(ba.ids),
				Err4xx:      ba.err4xx,
				SamplePath:  ba.samplePath,
			})
		}
	}
	sort.Slice(rep.BOLAFindings, func(i, j int) bool {
		if rep.BOLAFindings[i].DistinctIDs != rep.BOLAFindings[j].DistinctIDs {
			return rep.BOLAFindings[i].DistinctIDs > rep.BOLAFindings[j].DistinctIDs
		}
		return rep.BOLAFindings[i].IP.Compare(rep.BOLAFindings[j].IP) < 0
	})
	return rep
}

// AnalyzeLogFile runs API Discovery & BOLA analysis over an access log file.
func AnalyzeLogFile(path string, bolaThreshold int) (*AnalysisReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open access log %q: %w", path, err)
	}
	defer f.Close()
	az := NewAnalyzer(bolaThreshold)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		az.FeedLine(sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	rep := az.Report()
	return &rep, nil
}
