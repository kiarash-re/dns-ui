// Package match decides which DNS group a domain name belongs to.
//
// Group domain entries:
//
//	example.com          exact name only
//	*.example.com        every subdomain (not example.com itself)
//	api*.example.com     any other * is a wildcard for one or more characters
//	regexp:^.+\.cdn\.x$  regular expression
//	domain:example.com   the name and every subdomain (geosite style)
//	full:x / keyword:x   exact name / substring (geosite style)
//	geosite:google       a geosite.dat category (google@cn and google@!cn filter by attribute)
//
// When several groups match, the one listed first (lowest position) wins.
package match

import (
	"regexp"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/geo"
)

// Group is the input for one DNS group.
type Group struct {
	ID             int64
	Domains        []string
	ExcludeDomains []string
	Geosite        []string
}

type re struct {
	r    *regexp.Regexp
	prio int
}

type kw struct {
	s    string
	prio int
}

// Matcher is immutable after Build and safe for concurrent use.
type Matcher struct {
	ids           []int64          // prio -> group id
	full          map[string]int   // exact name -> lowest prio
	domain        map[string]int   // name and subdomains -> lowest prio
	sub           map[string]int   // subdomains only -> lowest prio
	multiFull     map[string][]int // overflow prios (sorted asc, deduped) when a key appears in 2+ groups
	multiDomain   map[string][]int
	multiSub      map[string][]int
	keywords      []kw
	regexes       []re
	globalExclude *Matcher
	groupExclude  map[int64]*Matcher
	Rules         int // number of rules after geosite expansion
	Missing       []string
}

// Build compiles groups in priority order. site may be nil.
func Build(groups []Group, site *geo.Site) *Matcher {
	return BuildWithGlobalBypass(groups, nil, site)
}

// BuildWithGlobalBypass compiles groups in priority order along with global bypass rules. site may be nil.
func BuildWithGlobalBypass(groups []Group, globalBypass []string, site *geo.Site) *Matcher {
	m := &Matcher{full: map[string]int{}, domain: map[string]int{}, sub: map[string]int{}}
	if len(globalBypass) > 0 {
		ge := Build([]Group{{ID: 1, Domains: globalBypass}}, site)
		if ge.Rules > 0 {
			m.globalExclude = ge
		}
		m.Missing = append(m.Missing, ge.Missing...)
	}
	for prio, g := range groups {
		m.ids = append(m.ids, g.ID)
		for _, d := range g.Domains {
			m.add(strings.TrimSpace(d), prio, site)
		}
		for _, c := range g.Geosite {
			m.add("geosite:"+strings.TrimSpace(c), prio, site)
		}
		if len(g.ExcludeDomains) > 0 {
			ex := Build([]Group{{ID: 1, Domains: g.ExcludeDomains}}, site)
			if ex.Rules > 0 {
				if m.groupExclude == nil {
					m.groupExclude = map[int64]*Matcher{}
				}
				m.groupExclude[g.ID] = ex
			}
			m.Missing = append(m.Missing, ex.Missing...)
		}
	}
	return m
}

func insertSortedUnique(s []int, v int) []int {
	i := 0
	for i < len(s) && s[i] < v {
		i++
	}
	if i < len(s) && s[i] == v {
		return s
	}
	s = append(s, 0)
	copy(s[i+1:], s[i:])
	s[i] = v
	return s
}

func addPrio(primary map[string]int, multi *map[string][]int, k string, prio int) {
	p, ok := primary[k]
	if !ok {
		primary[k] = prio
		return
	}
	if prio == p {
		return
	}
	if *multi == nil {
		*multi = map[string][]int{}
	}
	if prio < p {
		primary[k] = prio
		(*multi)[k] = insertSortedUnique((*multi)[k], p)
		return
	}
	(*multi)[k] = insertSortedUnique((*multi)[k], prio)
}

func (m *Matcher) add(d string, prio int, site *geo.Site) {
	if d == "" {
		return
	}
	lower := strings.ToLower(d)
	switch {
	case strings.HasPrefix(lower, "geosite:"):
		name := strings.TrimPrefix(lower, "geosite:")
		if site == nil {
			m.Missing = append(m.Missing, name)
			return
		}
		rules, ok := site.Rules(name)
		if !ok {
			m.Missing = append(m.Missing, name)
			return
		}
		for _, r := range rules {
			switch r.Type {
			case geo.Plain:
				m.keywords = append(m.keywords, kw{r.Value, prio})
			case geo.Regex:
				if x, err := regexp.Compile(r.Value); err == nil {
					m.regexes = append(m.regexes, re{x, prio})
				}
			case geo.Domain:
				addPrio(m.domain, &m.multiDomain, r.Value, prio)
			case geo.Full:
				addPrio(m.full, &m.multiFull, r.Value, prio)
			}
			m.Rules++
		}
		return
	case strings.HasPrefix(d, "regexp:"):
		if x, err := regexp.Compile(d[7:]); err == nil {
			m.regexes = append(m.regexes, re{x, prio})
			m.Rules++
		}
		return
	case strings.HasPrefix(lower, "domain:"):
		addPrio(m.domain, &m.multiDomain, Normalize(lower[7:]), prio)
	case strings.HasPrefix(lower, "full:"):
		addPrio(m.full, &m.multiFull, Normalize(lower[5:]), prio)
	case strings.HasPrefix(lower, "keyword:"):
		m.keywords = append(m.keywords, kw{lower[8:], prio})
	case strings.HasPrefix(lower, "*.") && !strings.Contains(lower[2:], "*"):
		addPrio(m.sub, &m.multiSub, Normalize(lower[2:]), prio)
	case strings.Contains(lower, "*"):
		if x, err := regexp.Compile(GlobRegexp(Normalize(lower))); err == nil {
			m.regexes = append(m.regexes, re{x, prio})
		}
	default:
		addPrio(m.full, &m.multiFull, Normalize(lower), prio)
	}
	m.Rules++
}

// GlobRegexp turns a name with * wildcards into an anchored regular expression.
func GlobRegexp(s string) string {
	parts := strings.Split(s, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return "^" + strings.Join(parts, ".+") + "$"
}

// Normalize lowercases a name and drops the trailing dot.
func Normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Valid reports whether a group domain entry can be compiled; it returns a reason when not.
func Valid(d string) (bool, string) {
	lower := strings.ToLower(d)
	switch {
	case strings.HasPrefix(d, "regexp:"):
		if _, err := regexp.Compile(d[7:]); err != nil {
			return false, "bad regular expression"
		}
		return true, ""
	case strings.HasPrefix(lower, "keyword:"):
		return len(d) > 8, "empty keyword"
	case strings.HasPrefix(lower, "geosite:"):
		return len(d) > 8, "empty category"
	}
	lower = strings.TrimPrefix(strings.TrimPrefix(lower, "domain:"), "full:")
	if lower == "" || strings.ContainsAny(lower, " /\\:@") {
		return false, "not a domain name"
	}
	return true, ""
}

func (m *Matcher) isExcluded(prio int, name string) bool {
	if len(m.groupExclude) == 0 {
		return false
	}
	ex := m.groupExclude[m.ids[prio]]
	return ex != nil && ex.Match(name) != 0
}

func (m *Matcher) checkMap(primary map[string]int, multi map[string][]int, key, name string, best int) int {
	p, ok := primary[key]
	if !ok || p >= best {
		return best
	}
	if !m.isExcluded(p, name) {
		return p
	}
	if multi != nil {
		for _, mp := range multi[key] {
			if mp >= best {
				break
			}
			if !m.isExcluded(mp, name) {
				return mp
			}
		}
	}
	return best
}

// Match returns the group id for a name, or 0.
func (m *Matcher) Match(name string) int64 {
	if m == nil || len(m.ids) == 0 {
		return 0
	}
	name = Normalize(name)
	if m.globalExclude != nil && m.globalExclude.Match(name) != 0 {
		return 0
	}
	best := len(m.ids)
	best = m.checkMap(m.full, m.multiFull, name, name, best)
	// walk the name and its parents: a.b.c -> a.b.c, b.c, c
	for s, first := name, true; ; first = false {
		best = m.checkMap(m.domain, m.multiDomain, s, name, best)
		if !first {
			best = m.checkMap(m.sub, m.multiSub, s, name, best)
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	for _, k := range m.keywords {
		if k.prio < best && strings.Contains(name, k.s) && !m.isExcluded(k.prio, name) {
			best = k.prio
		}
	}
	for _, r := range m.regexes {
		if r.prio < best && r.r.MatchString(name) && !m.isExcluded(r.prio, name) {
			best = r.prio
		}
	}
	if best == len(m.ids) {
		return 0
	}
	return m.ids[best]
}
