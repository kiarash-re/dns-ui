package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"

	"github.com/Sir-MmD/dns-ui/internal/match"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Telegram's limit for files sent by bots.
const tgPart = 49 << 20

// telegramClient returns an HTTP client for the Bot API, through local Xray or a node when chosen.
func (p *Panel) telegramClient(t config.Telegram) *http.Client {
	tr := &http.Transport{TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true}
	switch {
	case t.Via == config.TelegramViaXray:
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return p.dialTelegramViaXray(ctx, addr)
		}
	case t.Via > 0:
		if n, err := p.DB.Node(t.Via); err == nil && n.Addr != "" {
			// connect to the node's Layer 7 port; it forwards api.telegram.org for the panel
			addr := net.JoinHostPort(n.Addr, "443")
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
			}
			tr.TLSClientConfig = &tls.Config{ServerName: "api.telegram.org"}
		}
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: tr}
}

func (p *Panel) dialTelegramViaXray(ctx context.Context, targetAddr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if p.telegramXrayDial != nil {
		return p.telegramXrayDial(dctx, targetAddr)
	}
	if p.Xray == nil {
		return nil, errors.New("panel xray is not available")
	}
	return p.Xray.Dial(dctx, "", targetAddr)
}

func (p *Panel) telegramXrayAvailable() bool {
	if p.telegramXrayDial != nil {
		return true
	}
	return p.Xray != nil && p.Xray.Status().Running
}

func (p *Panel) tgCall(ctx context.Context, t config.Telegram, method string, body io.Reader, ctype string) error {
	if t.Token == "" || t.ChatID == "" {
		return errors.New("enter the bot token and the admin chat ID")
	}
	base := strings.TrimRight(p.telegramAPIBase, "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/bot"+t.Token+"/"+method, body)
	if err != nil {
		return errors.New("Telegram: invalid request URL")
	}
	req.Header.Set("Content-Type", ctype)
	resp, err := p.telegramClient(t).Do(req)
	if err != nil {
		// Go puts the request URL, bot token included, into the error: keep only the cause
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return errors.New("Telegram: " + strings.ReplaceAll(err.Error(), t.Token, "<token>"))
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return tgAPIError("Telegram: " + strings.ReplaceAll(out.Description, t.Token, "<token>"))
	}
	return nil
}

// tgAPIError is an answer from Telegram itself (as opposed to not reaching it).
type tgAPIError string

func (e tgAPIError) Error() string { return string(e) }

// tgSend sends a text message to the admin chat. When a chosen node cannot be reached
// (the alert may well be about that node) it tries the other nodes, local Xray if running,
// and finally the panel directly.
func (p *Panel) tgSend(ctx context.Context, t config.Telegram, text string) error {
	b, _ := json.Marshal(map[string]any{"chat_id": t.ChatID, "text": text, "disable_web_page_preview": true})
	routes := []int64{t.Via}
	if t.Via > 0 {
		nodes, _ := p.DB.Nodes()
		for _, n := range nodes {
			if !n.Local && n.Enabled && n.Joined && n.L7 && n.ID != t.Via {
				routes = append(routes, n.ID)
			}
		}
		if p.telegramXrayAvailable() {
			routes = append(routes, config.TelegramViaXray)
		}
		routes = append(routes, config.TelegramViaDirect)
	}
	var err error
	for _, via := range routes {
		tt := t
		tt.Via = via
		if err = p.tgCall(ctx, tt, "sendMessage", bytes.NewReader(b), "application/json"); err == nil {
			return nil
		}
		var api tgAPIError
		if errors.As(err, &api) {
			return err // Telegram answered: another route will not help
		}
	}
	return err
}

func (p *Panel) tgDocument(ctx context.Context, t config.Telegram, name string, r io.Reader, caption string) error {
	pr, pw := io.Pipe()
	defer pr.Close() // when tgCall returns without reading it all, the writer below stops too
	mw := multipart.NewWriter(pw)
	go func() {
		mw.WriteField("chat_id", t.ChatID)
		if caption != "" {
			mw.WriteField("caption", caption)
		}
		fw, err := mw.CreateFormFile("document", name)
		if err == nil {
			_, err = io.Copy(fw, r)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	return p.tgCall(ctx, t, "sendDocument", pr, mw.FormDataContentType())
}

// notify sends a notification when Telegram and that notification are on.
func (p *Panel) notify(kind, text string) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled {
		return
	}
	on := map[string]bool{"login": t.Notify.Login, "failed_login": t.Notify.FailedLogin, "node_down": t.Notify.NodeDown, "node_back_online": t.Notify.NodeDown, "cert_expiry": t.Notify.CertExpiry}[kind]
	if !on {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := p.tgSend(ctx, t, "DNS-UI: "+text); err != nil {
			p.Log.Warn("telegram notification failed", "comp", "telegram", "err", err)
		}
	}()
}

// sendBackup makes a backup and sends it to the admin chat, in parts over 49 MiB.
func (p *Panel) sendBackup(ctx context.Context, reason string) error {
	t := config.LoadTelegram(p.DB)
	f, err := os.CreateTemp(p.Dir, ".tg-backup-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	if err := p.WriteBackup(io.MultiWriter(f, h), t.BackupPassword); err != nil {
		return err
	}
	size, _ := f.Seek(0, io.SeekCurrent)
	name := BackupName(t.BackupPassword != "")
	sum := hex.EncodeToString(h.Sum(nil))
	parts := int((size + tgPart - 1) / tgPart)
	if parts < 1 {
		parts = 1
	}
	for i := 0; i < parts; i++ {
		if _, err := f.Seek(int64(i)*tgPart, io.SeekStart); err != nil {
			return err
		}
		n, caption := name, ""
		if parts > 1 {
			n = fmt.Sprintf("%s.part%d", name, i+1)
		} else {
			caption = fmt.Sprintf("DNS-UI backup, %s, SHA-256 %s", humanBytes(size), sum[:16])
		}
		if err := p.tgDocument(ctx, t, n, io.LimitReader(f, tgPart), caption); err != nil {
			p.DB.Audit(store.AuditEntry{Kind: "backup", Event: "Backup", Details: reason + ", " + err.Error(), Result: "retry"})
			return err
		}
	}
	if parts > 1 {
		p.tgSend(ctx, t, fmt.Sprintf("DNS-UI backup %s sent in %d parts, %s in total.\nSHA-256 of the whole file: %s\nRestore accepts all parts together, or join them with: cat %s.part* > %s", name, parts, humanBytes(size), sum, name, name))
	}
	enc := "unencrypted"
	if t.BackupPassword != "" {
		enc = "encrypted"
	}
	p.DB.Audit(store.AuditEntry{Kind: "backup", Event: "Backup", Details: fmt.Sprintf("%s, %s .zst, %s, sent to Telegram", reason, humanBytes(size), enc), Result: "sent"})
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func FormatAnalyticsDigest(report store.AnalyticsReport, roi analyticsCostROI, nodes []*store.Node, periodLabel string) string {
	var dns, fail int64
	var p95Max, p99Max int
	for _, v := range report.DNSNodeQoE {
		dns += v.Queries
		fail += v.Servfail
		if v.P95 > p95Max {
			p95Max = v.P95
		}
		if v.P99 > p99Max {
			p99Max = v.P99
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DNS-UI analytics (%s)\n", periodLabel)
	fmt.Fprintf(&b, "Traffic: %s\n", humanBytes(report.Comparison.TotalBytes))
	fmt.Fprintf(&b, "Expensive (1x): %s (%.1f%%) · Foreign direct (0x): %s\n", humanBytes(roi.ExpensiveBytes), roi.ExpensivePct, humanBytes(roi.DirectForeignBytes))
	fmt.Fprintf(&b, "Estimated saved: %s\n", humanBytes(roi.EstimatedSavedBytes))
	fmt.Fprintf(&b, "DNS: %d queries · Cache hit: %.1f%% · p95/p99: %d/%dms · SERVFAIL: %d (%.2f%%)\n", dns, report.Comparison.CacheHitPct, p95Max, p99Max, fail, report.Comparison.ServfailPct)
	fmt.Fprintf(&b, "L7 failure rate: %.2f%% · Active clients: %d\n", report.Comparison.L7FailurePct, report.Comparison.ActiveClients)
	fmt.Fprintf(&b, "Abuse alerts: %d IP-hopping · %d spikes", len(report.Abuse.IPHopping), len(report.Abuse.Spikes))
	if len(report.Domains) > 0 {
		type domainAgg struct {
			dest  string
			total int64
		}
		totals := make(map[string]int64, len(report.Domains))
		for _, d := range report.Domains {
			if d.Dest == "" {
				continue
			}
			totals[d.Dest] += d.Total
		}
		top := make([]domainAgg, 0, len(totals))
		for dest, total := range totals {
			top = append(top, domainAgg{dest: dest, total: total})
		}
		slices.SortFunc(top, func(a, b domainAgg) int {
			if a.total != b.total {
				if a.total > b.total {
					return -1
				}
				return 1
			}
			return strings.Compare(a.dest, b.dest)
		})
		if len(top) > 0 {
			limit := min(5, len(top))
			b.WriteString("\nTop domains:")
			for i := 0; i < limit; i++ {
				fmt.Fprintf(&b, "\n  %d. %s (%s)", i+1, top[i].dest, humanBytes(top[i].total))
			}
		}
	}
	return b.String()
}
func (p *Panel) sendAnalyticsDigest(ctx context.Context, period string) error {
	duration := 24 * time.Hour
	if period == "weekly" {
		duration = 168 * time.Hour
	} else if period != "daily" {
		return fmt.Errorf("invalid digest period")
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	f := store.AnalyticsFilter{From: now.Add(-duration), To: now}
	f.Period, _ = analyticsAutoPeriod(duration)
	for _, n := range nodes {
		country := strings.ToUpper(n.Info.CC)
		if country == "" {
			for _, host := range []string{n.Addr, n.Addr6} {
				if addr, e := netip.ParseAddr(host); e == nil {
					if country = strings.ToUpper(p.Country(addr)); country != "" {
						break
					}
				}
			}
		}
		if country == "IR" {
			f.IranNodeIDs = append(f.IranNodeIDs, n.ID)
		} else if !n.Local && (n.L7 || n.L4) && country != "" {
			f.ForeignNodeIDs = append(f.ForeignNodeIDs, n.ID)
		}
	}
	report, err := p.DB.Analytics(ctx, f)
	if err != nil {
		return err
	}
	cfg := config.LoadDNS(p.DB)
	if len(cfg.GlobalBypassDomains) > 0 {
		bypass := match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, p.geoSite())
		for i := range report.Domains {
			report.Domains[i].Bypassed = bypass.Match(report.Domains[i].Dest) != 0
		}
	}
	roi, err := p.buildCostROI(ctx, f, report, nodes)
	if err != nil {
		return err
	}
	return p.tgSend(ctx, config.LoadTelegram(p.DB), FormatAnalyticsDigest(report, roi, nodes, period))
}
