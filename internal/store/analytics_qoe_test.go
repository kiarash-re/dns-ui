package store

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestAnalyticsQoEEmptyAndSamples(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain-%t", plain), func(t *testing.T) {
			db := OpenTestDB(t, func(c *Config) { c.DisableTimescale = plain; c.PgBouncer = true; c.ExecMode = "exec" })
			ctx := context.Background()
			from := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
			f := AnalyticsFilter{From: from, To: from.Add(time.Hour), Period: 5 * time.Minute}
			report, err := db.Analytics(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			v := reflect.ValueOf(report)
			for i := 0; i < v.NumField(); i++ {
				if v.Field(i).Kind() == reflect.Slice && v.Field(i).IsNil() {
					t.Errorf("%s is nil", v.Type().Field(i).Name)
				}
			}
			if report.Abuse.IPHopping == nil || report.Abuse.Spikes == nil {
				t.Error("nil abuse slices")
			}
			c := report.Comparison
			for name, p := range map[string]*float64{"traffic": c.TotalBytesDeltaPct, "expensive": c.ExpensiveDeltaPct, "dns": c.DNSQueriesDeltaPct, "cache": c.CacheHitDeltaPct, "servfail": c.ServfailDeltaPct, "l7": c.L7FailureDeltaPct, "clients": c.ActiveClientsDeltaPct} {
				if p != nil {
					t.Errorf("empty %s delta = %v", name, *p)
				}
			}
			for _, x := range []float64{c.CacheHitPct, c.ServfailPct, c.L7FailurePct} {
				if x != 0 || math.IsNaN(x) || math.IsInf(x, 0) {
					t.Errorf("empty rate = %v", x)
				}
			}
			at := from.Add(5 * time.Minute)
			for _, sql := range []string{
				`INSERT INTO roll_outbound_traffic SELECT $1,1,'tag-'||i,true,i,0,1 FROM generate_series(1,10) i`,
				`INSERT INTO roll_outbound_traffic VALUES($1,1,'',false,2,0,1)`,
				`INSERT INTO roll_domain_traffic SELECT $1,1,1,'host-'||i||'.example',true,i,0,1 FROM generate_series(1,10) i`,
				`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,dot,latency) VALUES($1,1,1,1,'',0,8,0,6,0,0,ARRAY[0,0,8]::bigint[]),($1,1,1,1,'',2,2,0,0,0,0,ARRAY[0,0,2]::bigint[])`,
			} {
				if _, err := db.Pool.Exec(ctx, sql, at); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.AddClientStatusSample(ctx, at, 0, AnalyticsClientStatus{Online: 2, Active: 3}); err != nil {
				t.Fatal(err)
			}
			if err := db.AddClientStatusSample(ctx, at, 1, AnalyticsClientStatus{Online: 7}); err != nil {
				t.Fatal(err)
			}
			report, err = db.Analytics(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.OutboundSeries) != 10 {
				t.Errorf("outbound series = %+v", report.OutboundSeries)
			}
			if len(report.DomainBreakdown) != 9 {
				t.Errorf("domain breakdown = %+v", report.DomainBreakdown)
			} else {
				found := false
				for _, d := range report.DomainBreakdown {
					if d.IsOther && d.Label == "Other" {
						found = true
					}
				}
				if !found {
					t.Error("missing Other domains")
				}
			}
			if len(report.DNSNodeQoE) != 1 || report.DNSNodeQoE[0].Queries != 10 || report.DNSNodeQoE[0].Servfail != 2 || report.DNSNodeQoE[0].CacheHitPct != 60 || report.DNSNodeQoE[0].ServfailRatePct != 20 || report.DNSNodeQoE[0].P99 != 2 {
				t.Errorf("DNS QoE = %+v", report.DNSNodeQoE)
			}
			if len(report.DNS) != 1 || report.DNS[0].Servfail != 2 || report.DNS[0].P99 != 2 || report.DNS[0].ServfailPct != 20 {
				t.Errorf("DNS = %+v", report.DNS)
			}
			if len(report.ClientStatusHistory) != 1 || report.ClientStatusHistory[0].Online != 2 {
				t.Errorf("fleet history = %+v", report.ClientStatusHistory)
			}
			f.NodeID = 1
			filtered, err := db.Analytics(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if len(filtered.ClientStatusHistory) != 1 || filtered.ClientStatusHistory[0].Online != 7 {
				t.Errorf("node history = %+v", filtered.ClientStatusHistory)
			}
			n, err := db.BatchedDeleteBefore(ctx, "client_status_stats", "ts", at.Add(time.Minute), 100, 10)
			if err != nil || n != 2 {
				t.Errorf("delete = %d, %v", n, err)
			}

			// Seed populated nodes, clients, groups, conn_logs, dns_logs, and previous-window traffic for QoE, Abuse & Comparison.
			nd := &Node{Name: "edge-1", L7: true, Enabled: true, Joined: true}
			if err := db.SaveNode(nd); err != nil {
				t.Fatal(err)
			}
			grp := &Group{Name: "Streaming", NodeID: nd.ID, Domains: []string{"stream.example"}, Enabled: true}
			if err := db.SaveGroup(grp); err != nil {
				t.Fatal(err)
			}
			cl := &Client{Name: "alice", Enabled: true, IPs: []string{"192.0.2.10"}, MaxDevices: 3}
			if err := db.SaveClient(cl); err != nil {
				t.Fatal(err)
			}
			prevAt := from.Add(-30 * time.Minute)
			// Previous window: 20 MB traffic for alice, 100 DNS queries for alice
			if _, err := db.Pool.Exec(ctx, `INSERT INTO roll_traffic(bucket,node_id,layer,up,down,conns) VALUES($1,$3,1,10000000,10000000,1),($2,$3,1,40000000,40000000,2)`, prevAt, at, nd.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,layer,client,dest,node_id,group_id,up,down,result,client_id) VALUES
				(1,$1,$1,1,'192.0.2.10','stream.example',$5,$3,10000000,10000000,'closed',$4),
				(2,$2,$2,1,'192.0.2.10','stream.example',$5,$3,40000000,40000000,'closed',$4),
				(3,$2,$2,1,'192.0.2.11','stream.example',$5,$3,0,0,'tls_timeout',$4),
				(4,$2,$2,1,'192.0.2.12','stream.example',$5,$3,0,0,'reset',$4),
				(5,$2,$2,1,'192.0.2.13','stream.example',$5,$3,0,0,'closed',$4)`, prevAt, at, grp.ID, cl.ID, nd.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode)
				SELECT i,$1::timestamptz,'192.0.2.10','stream.example',1,$3::bigint,$4::bigint,1,0 FROM generate_series(1,100) i
				UNION ALL
				SELECT 1000+i,$2::timestamptz,'192.0.2.10','stream.example',1,$3::bigint,$4::bigint,1,0 FROM generate_series(1,500) i`, prevAt, at, grp.ID, nd.ID); err != nil {
				t.Fatal(err)
			}
			f.NodeID = 0
			full, err := db.Analytics(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if len(full.EdgeQoE) != 1 || full.EdgeQoE[0].TotalConns != 4 || full.EdgeQoE[0].FailureRatePct != 50 {
				t.Errorf("EdgeQoE (expect 2/4 = 50%% without double-counting tls_timeout): %+v", full.EdgeQoE)
			}
			if len(full.ClientsByDNS) != 1 || full.ClientsByDNS[0].Name != "alice" || full.ClientsByDNS[0].Queries != 500 {
				t.Errorf("ClientsByDNS = %+v", full.ClientsByDNS)
			}
			if len(full.Abuse.IPHopping) != 1 || full.Abuse.IPHopping[0].DistinctIPs != 4 || len(full.Abuse.IPHopping[0].SampleIPs) != 4 {
				t.Errorf("IPHopping = %+v", full.Abuse.IPHopping)
			}
			var gotTrafficSpike, gotDNSSpike bool
			for _, sp := range full.Abuse.Spikes {
				if sp.Kind == "client_traffic" && sp.Label == "alice" && sp.Ratio >= 3 {
					gotTrafficSpike = true
				}
				if sp.Kind == "client_dns" && sp.Label == "alice" && sp.Ratio >= 3 {
					gotDNSSpike = true
				}
			}
			if !gotTrafficSpike || !gotDNSSpike {
				t.Errorf("expected client_traffic and client_dns spikes, got %+v", full.Abuse.Spikes)
			}
			if full.Comparison.TotalBytesDeltaPct == nil || math.Abs(*full.Comparison.TotalBytesDeltaPct-300) > 0.1 {
				t.Errorf("TotalBytesDeltaPct = %v, want 300", full.Comparison.TotalBytesDeltaPct)
			}
		})
	}
}
