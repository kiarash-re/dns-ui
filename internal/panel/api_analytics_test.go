package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAnalyticsReportsAndBypass(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain-%t", plain), func(t *testing.T) {
			cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) {
				c.DisableTimescale, c.PgBouncer, c.ExecMode = plain, true, "exec"
			})
			defer cleanup()
			p, err := OpenWithConfig(t.TempDir(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			ctx := context.Background()
			for _, node := range []*store.Node{
				{Name: "foreign", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "DE"}},
				{Name: "iran", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "IR"}},
				{Name: "unknown", L7: true, Enabled: true, Joined: true},
			} {
				if err := p.DB.SaveNode(node); err != nil {
					t.Fatal(err)
				}
			}
			at := time.Now().UTC().Truncate(24 * time.Hour).Add(-24*time.Hour + 2*time.Hour + 5*time.Minute)
			shards := []string{
				`INSERT INTO roll_traffic VALUES($1,1,1,200,300,1)`,
				`INSERT INTO roll_outbound_traffic VALUES($1,1,'',false,8,2,1),($1,2,'',false,9,1,1),($1,3,'',false,7,3,1)`,
				`INSERT INTO roll_outbound_traffic SELECT $1,2,'route-'||i,true,i,0,1 FROM generate_series(1,10) i`,
				`INSERT INTO roll_domain_traffic VALUES($1,2,1,'cdn.example.org',true,4,36,1)`,
				`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,dot,latency) VALUES($1,2,1,1,'',0,10,20,7,0,10,ARRAY[0,0,10]::bigint[])`,
				`INSERT INTO node_sys_stats VALUES($1,1,25,40,50,0.5)`,
			}
			for _, sql := range shards {
				if _, err := p.DB.Pool.Exec(ctx, sql, at); err != nil {
					t.Fatal(err)
				}
			}
			if p.DB.HasTimescaleDB() {
				var aggregates, refreshJobs int
				if err := p.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM timescaledb_information.continuous_aggregates WHERE view_schema = current_schema()`).Scan(&aggregates); err != nil || aggregates != 8 {
					t.Fatalf("continuous aggregates = %d, error = %v", aggregates, err)
				}
				if err := p.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM timescaledb_information.jobs j JOIN timescaledb_information.continuous_aggregates a ON j.hypertable_name = a.view_name AND j.hypertable_schema = a.view_schema WHERE a.view_schema = current_schema() AND j.proc_name = 'policy_refresh_continuous_aggregate'`).Scan(&refreshJobs); err != nil || refreshJobs != 8 {
					t.Fatalf("continuous aggregate jobs = %d, error = %v", refreshJobs, err)
				}
				for _, source := range []string{"roll_traffic", "roll_dns", "roll_outbound_traffic", "roll_domain_traffic"} {
					for _, suffix := range []string{"_hour", "_day"} {
						var rerr error
						for attempt := 0; attempt < 10; attempt++ {
							_, rerr = p.DB.Pool.Exec(ctx, `CALL refresh_continuous_aggregate('`+source+suffix+`', NULL, NULL)`)
							if rerr == nil || !strings.Contains(rerr.Error(), "55P03") {
								break
							}
							time.Sleep(200 * time.Millisecond)
						}
						if rerr != nil {
							t.Fatal(rerr)
						}
					}
				}
			}
			w := newWebServer(p)
			getReport := func(period, filter string) analyticsOutput {
				t.Helper()
				rec := httptest.NewRecorder()
				from, to := at.Truncate(24*time.Hour), at.Truncate(24*time.Hour).Add(24*time.Hour)
				r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics?from=%d&to=%d&period=%s%s", from.UnixMilli(), to.UnixMilli(), period, filter), nil)
				w.analytics(rec, r)
				if rec.Code != http.StatusOK {
					t.Fatalf("Analytics HTTP %d: %s", rec.Code, rec.Body.String())
				}
				var out analyticsOutput
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			for _, period := range []string{"5m", "1h", "1d"} {
				out := getReport(period, "")
				if len(out.Traffic) != 1 || out.Traffic[0].Total != 500 || len(out.DNS) != 1 || out.DNS[0].DoT != 10 || out.DNS[0].P95 != 2 || out.DNS[0].Misses != 3 || len(out.History) != 1 || !out.Database.PgBouncer || len(out.Domains) != 1 || out.Domains[0].Total != 40 {
					t.Fatalf("unexpected %s report: %+v", period, out)
				}
				cost := map[string]int64{}
				for _, item := range out.Cost {
					cost[item.Label] = item.Total
				}
				if len(cost) != 12 || cost["Foreign Direct"] != 10 || cost["Iran Direct"] != 10 || cost["Other Direct"] != 10 || cost["Other"] != 3 {
					t.Fatalf("unexpected %s report cost: %v", period, cost)
				}
			}
			filtered := getReport("5m", "&node_id=1")
			if len(filtered.Domains) != 0 || len(filtered.Cost) != 1 || filtered.Cost[0].Label != "Foreign Direct" {
				t.Fatalf("node filter returned %+v", filtered)
			}
			unconfirmed := httptest.NewRecorder()
			w.analyticsBypass(unconfirmed, httptest.NewRequest(http.MethodPost, "/api/v1/analytics/bypass", strings.NewReader(`{"domain":"cdn.example.org"}`)))
			if unconfirmed.Code != http.StatusBadRequest || !strings.Contains(unconfirmed.Body.String(), "confirm_global") {
				t.Fatalf("unconfirmed global bypass: %d %s", unconfirmed.Code, unconfirmed.Body)
			}
			for _, test := range []struct {
				domain  string
				status  int
				changed bool
			}{
				{"192.0.2.10", http.StatusBadRequest, false}, {"*.example.org", http.StatusBadRequest, false},
				{"CDN.Example.ORG.", http.StatusOK, true}, {"cdn.example.org", http.StatusOK, false},
			} {
				rec := httptest.NewRecorder()
				w.analyticsBypass(rec, httptest.NewRequest(http.MethodPost, "/api/v1/analytics/bypass", strings.NewReader(fmt.Sprintf(`{"domain":%q,"confirm_global":true}`, test.domain))))
				if rec.Code != test.status || (test.status == http.StatusOK && !strings.Contains(rec.Body.String(), fmt.Sprintf(`"changed":%t`, test.changed))) {
					t.Fatalf("Bypass %q HTTP %d: %s", test.domain, rec.Code, rec.Body.String())
				}
			}
			settings := config.LoadDNS(p.DB)
			if len(settings.GlobalBypassDomains) != 1 || settings.GlobalBypassDomains[0] != "cdn.example.org" || !getReport("1h", "").Domains[0].Bypassed {
				t.Fatalf("unexpected bypass settings: %+v", settings.GlobalBypassDomains)
			}
		})
	}
}
