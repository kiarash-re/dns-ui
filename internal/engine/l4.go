package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

// Layer 4 runs in nftables, table "ip dns-ui":
//
//	map g<ID>  client IP -> real IP, one per Layer 4 group, entries time out after 30 min idle
//	chain l4_pre   pool IP + group ports -> mark the flow and DNAT to the client's entry in g<ID>
//	chain l4_post  marked flows are masqueraded out of this server
//	chain l4_count speed limits of clients over their data limit (dropping above the rate),
//	               then byte counters in total and per client (sets acct_up / acct_down)
//
// The panel adds a map entry each time a client looks up a name of the group.

const (
	nftTable    = "dns-ui"
	markBase    = 0x0d5e0000
	markXray    = 0x0d5f0000
	markMask    = 0xffff0000
	markAllMask = 0xfffe0000 // matches both markBase (0x0d5e....) and markXray (0x0d5f....)
	mapTTL      = 30 * time.Minute
)

type mapping struct {
	name    string
	real    netip.Addr
	expires time.Time
}

type nftL4 struct {
	log            *slog.Logger
	fwdWarn        bool // warned that IP forwarding is off
	mu             sync.Mutex
	active         bool
	marker         string
	run            func(context.Context, string) error
	pendingDelete  bool
	pendingRules   bool
	pendingClients bool
	groups         map[int64]bool
	maps           map[int64]map[netip.Addr]mapping
	last           map[string][2]int64 // counters at the previous read: "up"/"down" and per client
	lastAcc        map[string]int64
	usageAc        map[string]int64
	flowGeneration uint64
	flowAt         time.Time
	flowLast       map[l4FlowCounter]int64
}

func newL4(log *slog.Logger) *nftL4 {
	return &nftL4{log: log, run: nft, groups: map[int64]bool{}, maps: map[int64]map[netip.Addr]mapping{}, last: map[string][2]int64{}, lastAcc: map[string]int64{}, usageAc: map[string]int64{}}
}

// l4ThrottleRules emits a Direct/Xray mark check. Move that check to the
// jumps in l4_count so one per-client rate limit covers all outbound paths.
// Apply the same transformation to full policies and client-only updates.
func sharedThrottleRules(script, prefix string) string {
	match := fmt.Sprintf("%sct mark & 0x%08x == 0x%08x ct direction ", prefix, markAllMask, markBase)
	return strings.ReplaceAll(script, match, prefix+"ct direction ")
}

func nft(parent context.Context, script string) error {
	if strings.HasPrefix(script, "flush chain ip "+nftTable+" "+l4ThrottleChain+"\n") {
		script = sharedThrottleRules(script, "add rule ip "+nftTable+" "+l4ThrottleChain+" ")
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("nft: %w", ctx.Err())
		}
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft: %s", msg)
	}
	return nil
}

// A zero base means the group must be blocked before DNAT.
func (g GroupConf) l4MarkBase(xrayEnabled bool) uint32 {
	if g.WTTunnelID > 0 {
		if mark, err := g.wtMark(); err == nil {
			return mark
		}
		if !g.WTFailOpen {
			return 0
		}
	} else if g.XrayOutbound != "" && xrayEnabled {
		return markXray
	}
	return markBase
}

// ruleset builds the nftables script for the Layer 4 groups of cfg.
func ruleset(cfg Config) (string, map[int64]bool) {
	groups := map[int64]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\ntable ip %s {\n", nftTable, nftTable, nftTable)
	b.WriteString("\tcounter up {}\n\tcounter down {}\n")
	b.WriteString("\tset acct_up { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	b.WriteString("\tset acct_down { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	b.WriteString("\tset flow_up { type mark . ipv4_addr . ipv4_addr . ifname; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	b.WriteString("\tset flow_down { type mark . ipv4_addr . ipv4_addr . ifname; size 65535; flags dynamic,timeout; timeout 2h; }\n")

	var rules, guards, drops []string
	for _, g := range cfg.Groups {
		if g.Layer != "L4" || g.Pool == "" || len(g.Ports) == 0 {
			continue
		}
		pool, err := netip.ParseAddr(g.Pool)
		if err != nil || !pool.Is4() {
			continue
		}
		groups[g.ID] = true
		fmt.Fprintf(&b, "\tmap g%d { type ipv4_addr : ipv4_addr; size 262144; flags timeout; timeout %dm; }\n", g.ID, int(mapTTL.Minutes()))
		byProto := map[string][]string{}
		for _, p := range g.Ports {
			r := fmt.Sprint(p.From)
			if p.To > p.From {
				r = fmt.Sprintf("%d-%d", p.From, p.To)
			}
			for _, proto := range []string{"tcp", "udp"} {
				if p.Proto == proto || p.Proto == "both" {
					byProto[proto] = append(byProto[proto], r)
				}
			}
		}
		base := g.l4MarkBase(cfg.XrayEnabled)
		strictWT := g.WTTunnelID > 0 && !g.WTFailOpen
		if strictWT && base != 0 {
			guards = append(guards, fmt.Sprintf("\t\tct direction original ct mark & 0x%08x == 0x%08x oifname != %q drop\n",
				wattunnel.WatTunnelMarkSlotMask, base, g.WTTunnelIface))
		}
		markVal := base | (uint32(g.ID) & 0xffff)
		for _, proto := range []string{"tcp", "udp"} {
			if len(byProto[proto]) == 0 {
				continue
			}
			match := fmt.Sprintf("ip daddr %s %s dport { %s }", pool, proto, strings.Join(byProto[proto], ", "))
			if base == 0 {
				// Prerouting mangle also sees existing flows that skip dstnat.
				drops = append(drops, "\t\tct direction original "+match+" drop\n")
				continue
			}
			if strictWT {
				// Never reuse a previous direct DNAT after a group switches to a tunnel.
				drops = append(drops, fmt.Sprintf("\t\tct direction original %s ct status dnat ct mark != 0x%08x drop\n", match, markVal))
			}
			marks := fmt.Sprintf("ct mark set 0x%08x", markVal)
			if base != markBase {
				marks += fmt.Sprintf(" meta mark set 0x%08x", markVal)
			}
			rules = append(rules, fmt.Sprintf("\t\t%s %s dnat ip to ip saddr map @g%d", match, marks, g.ID))
		}
	}
	b.WriteString("\tchain l4_mangle {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	for _, drop := range drops {
		b.WriteString(drop)
	}
	fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction original meta mark set ct mark\n", markMask, markXray)
	fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction original meta mark set ct mark\n", wattunnel.WatTunnelMarkClassMask, wattunnel.WatTunnelMarkClass)
	b.WriteString("\t}\n")
	b.WriteString("\tchain l4_pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range rules {
		b.WriteString(r + "\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain l4_post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	classes := []string{
		fmt.Sprintf("ct mark & 0x%08x == 0x%08x", markAllMask, markBase),
		fmt.Sprintf("ct mark & 0x%08x == 0x%08x", wattunnel.WatTunnelMarkClassMask, wattunnel.WatTunnelMarkClass),
	}
	for _, class := range classes {
		fmt.Fprintf(&b, "\t\t%s masquerade\n", class)
	}
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain %s {\n", l4ThrottleChain)
	var limits strings.Builder
	for prefix, rate := range ipv4ThrottleRates(cfg.Throttle) {
		l4ThrottleRules(&limits, "\t\t", prefix, rate)
	}
	b.WriteString(sharedThrottleRules(limits.String(), "\t\t"))
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain l4_count {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	if cfg.XrayEnabled && cfg.XrayKillSwitch && isSafeIface(cfg.XrayTUN) {
		// Fail-closed L4 kill switch: drop Xray-marked flows if they would ever leave a non-TUN interface.
		fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction original oifname != %q drop\n", markMask, markXray, cfg.XrayTUN)
	}
	for _, guard := range guards {
		b.WriteString(guard)
	}
	for _, class := range classes {
		fmt.Fprintf(&b, "\t\t%s jump %s\n", class, l4ThrottleChain)
		fmt.Fprintf(&b, "\t\t%s ct direction original update @flow_up { ct mark . ip saddr . ip daddr . meta oifname counter }\n", class)
		fmt.Fprintf(&b, "\t\t%s ct direction reply update @flow_down { ct mark . ip daddr . ip saddr . meta iifname counter }\n", class)
		fmt.Fprintf(&b, "\t\t%s ct direction original counter name up update @acct_up { ip saddr counter } accept\n", class)
		fmt.Fprintf(&b, "\t\t%s ct direction reply counter name down update @acct_down { ip daddr counter } accept\n", class)
	}
	b.WriteString("\t}\n}\n")
	return b.String(), groups
}

func (l *nftL4) apply(cfg Config, allowed func(client netip.Addr, gid int64) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	script, groups := ruleset(cfg)
	if !cfg.L4 || len(groups) == 0 {
		return l.disableLocked()
	}
	l.pendingRules = true
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("the nft command is missing (apt install nftables)")
	}
	if l.marker != "" {
		// A process may exit after applying the batch but before saving its config.
		// Record ownership first so a disabled startup can reconcile that table.
		if err := os.WriteFile(l.marker, []byte(nftTable+"\n"), 0600); err != nil {
			return fmt.Errorf("mark L4 rules: %w", err)
		}
	}
	// a container cannot change this (its /proc/sys is read-only): the host must have it on
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		if !l.fwdWarn {
			l.fwdWarn = true
			l.log.Warn("IP forwarding is off, so Layer 4 cannot forward: turn on net.ipv4.ip_forward on the server (sysctl -w net.ipv4.ip_forward=1)", "comp", "l4")
		}
	} else {
		l.fwdWarn = false
	}
	ensurePool(cfg, l.log)
	// keep the live mappings of groups that still exist
	var keep strings.Builder
	now := time.Now()
	for gid, m := range l.maps {
		if !groups[gid] {
			delete(l.maps, gid)
			continue
		}
		for c, mp := range m {
			left := mp.expires.Sub(now)
			if left <= time.Second || !allowed(c, gid) {
				delete(m, c)
				continue
			}
			fmt.Fprintf(&keep, "add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, c, int(left.Seconds()), mp.real)
		}
	}
	if err := l.run(context.Background(), script+keep.String()); err != nil {
		return err
	}
	l.active = true
	l.pendingRules, l.pendingDelete, l.pendingClients = false, false, false
	l.groups = groups
	l.last = map[string][2]int64{}
	l.lastAcc = map[string]int64{}
	l.resetFlowCounters()
	return nil
}

func (l *nftL4) mapClient(ctx context.Context, gid int64, client, real netip.Addr, name string) error {
	if !client.Is4() || !real.Is4() {
		return fmt.Errorf("Layer 4 needs IPv4 (client %s, destination %s)", client, real)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active || l.pendingDelete || l.pendingRules || l.pendingClients || !l.groups[gid] {
		return fmt.Errorf("group %d has no Layer 4 rules on this server", gid)
	}
	cur, ok := l.maps[gid][client]
	if ok && cur.real == real && time.Until(cur.expires) > 0 && cur.name != name {
		name = "" // The same address currently serves more than one candidate name.
	}
	if ok && cur.real == real && time.Until(cur.expires) > mapTTL-2*time.Minute {
		cur.name = name
		l.maps[gid][client] = cur
		return nil
	}
	add := fmt.Sprintf("add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, client, int(mapTTL.Seconds()), real)
	del := fmt.Sprintf("delete element ip %s g%d { %s }\n", nftTable, gid, client)
	var err error
	if ok {
		if err = l.run(ctx, del+add); err != nil {
			err = l.run(ctx, add)
		}
	} else if err = l.run(ctx, add); err != nil {
		err = l.run(ctx, del+add)
	}
	if err != nil {
		return err
	}
	if l.maps[gid] == nil {
		l.maps[gid] = map[netip.Addr]mapping{}
	}
	l.maps[gid][client] = mapping{name: name, real: real, expires: time.Now().Add(mapTTL)}
	return nil
}

func (l *nftL4) mappings() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	now := time.Now()
	for _, m := range l.maps {
		for c, mp := range m {
			if mp.expires.Before(now) {
				delete(m, c)
				continue
			}
			n++
		}
	}
	return n
}

type nftJSON struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

// counters returns the bytes moved since the previous call, and new flows (0: not tracked).
func (l *nftL4) counters() (up, down, conns int64) {
	l.mu.Lock()
	active := l.active
	l.mu.Unlock()
	if !active {
		return 0, 0, 0
	}
	out, err := exec.Command("nft", "-j", "list", "counters", "table", "ip", nftTable).Output()
	if err != nil {
		return 0, 0, 0
	}
	var doc nftJSON
	if json.Unmarshal(out, &doc) != nil {
		return 0, 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, obj := range doc.Nftables {
		raw, ok := obj["counter"]
		if !ok {
			continue
		}
		var c struct {
			Name    string `json:"name"`
			Bytes   int64  `json:"bytes"`
			Packets int64  `json:"packets"`
		}
		json.Unmarshal(raw, &c)
		prev := l.last[c.Name]
		d := c.Bytes - prev[0]
		if d < 0 {
			d = c.Bytes
		}
		l.last[c.Name] = [2]int64{c.Bytes, c.Packets}
		switch c.Name {
		case "up":
			up = d
		case "down":
			down = d
		}
	}
	return up, down, 0
}

// usage returns bytes per client since the previous call (from the acct sets).
func (l *nftL4) usage() map[string]int64 {
	out := map[string]int64{}
	l.mu.Lock()
	active := l.active
	l.mu.Unlock()
	if !active {
		return out
	}
	for _, set := range []string{"acct_up", "acct_down"} {
		raw, err := exec.Command("nft", "-j", "list", "set", "ip", nftTable, set).Output()
		if err != nil {
			continue
		}
		var doc nftJSON
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, obj := range doc.Nftables {
			sraw, ok := obj["set"]
			if !ok {
				continue
			}
			var s struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Bytes int64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			}
			json.Unmarshal(sraw, &s)
			l.mu.Lock()
			nextAcc := make(map[string]int64, len(s.Elem))
			for _, e := range s.Elem {
				key := set + "|" + e.Elem.Val
				prev := l.lastAcc[key]
				d := e.Elem.Counter.Bytes - prev
				if d < 0 {
					d = e.Elem.Counter.Bytes
				}
				nextAcc[key] = e.Elem.Counter.Bytes
				if d > 0 {
					out[e.Elem.Val] += d
				}
			}
			// Keep keys from other sets while pruning stale entries from this set.
			prefix := set + "|"
			for k, v := range l.lastAcc {
				if !strings.HasPrefix(k, prefix) {
					nextAcc[k] = v
				}
			}
			l.lastAcc = nextAcc
			l.mu.Unlock()
		}
	}
	return out
}

func (l *nftL4) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.disableLocked()
}

// A failed removal leaves enough state to retry on the next apply, close or
// restart. Never reuse mappings from before a disable, even on failure.
func (l *nftL4) disableLocked() error {
	if !l.active && !l.pendingDelete {
		if l.marker == "" {
			l.pendingRules = false
			return nil
		}
		if _, err := os.Stat(l.marker); errors.Is(err, os.ErrNotExist) {
			l.pendingRules = false
			return nil
		} else if err != nil {
			return fmt.Errorf("check L4 ownership: %w", err)
		}
	}
	l.pendingDelete = true
	clear(l.maps)
	// Creating the table if absent and deleting it in one batch is idempotent.
	if err := l.run(context.Background(), fmt.Sprintf("table ip %s\ndelete table ip %s\n", nftTable, nftTable)); err != nil {
		return fmt.Errorf("remove L4 rules: %w", err)
	}
	if l.marker != "" {
		if err := os.Remove(l.marker); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear L4 ownership: %w", err)
		}
	}
	l.active, l.pendingDelete, l.pendingRules, l.pendingClients = false, false, false, false
	clear(l.groups)
	clear(l.last)
	clear(l.lastAcc)
	l.resetFlowCounters()
	return nil
}

// ensurePool adds pool IPs that are missing from this server to the interface of the default
// route, so the server answers for them.
func ensurePool(cfg Config, log *slog.Logger) {
	have := map[netip.Addr]bool{}
	for _, a := range LocalAddrs() {
		have[a] = true
	}
	dev := defaultDev()
	for _, s := range cfg.Pool {
		a, err := netip.ParseAddr(s)
		if err != nil || have[a] || dev == "" {
			continue
		}
		if out, err := exec.Command("ip", "addr", "add", a.String()+"/32", "dev", dev).CombinedOutput(); err != nil {
			log.Warn("could not add pool IP", "ip", a, "dev", dev, "err", strings.TrimSpace(string(out)))
		} else {
			log.Info("pool IP added to interface", "ip", a, "dev", dev)
		}
	}
}

func isSafeIface(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func defaultDev() string {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}
