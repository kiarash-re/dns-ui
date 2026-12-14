package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestDomainDetailStorage(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	since := now.Add(-time.Hour)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer) VALUES
 (1,$1,'a','EXAMPLE.com.',1,1,1,1,0,'1.2.3.4'),(2,$1,'a','example.com',1,2,1,1,0,'1.2.3.4'),(3,$1,'a','otherexample.com',1,1,1,1,0,'1.2.3.4'),(4,$1,'a','example.com',1,1,1,1,3,'')`, now.Add(-time.Minute))
	exec(`INSERT INTO conn_logs(id,ts,end_ts,client,dest,group_id,node_id,layer,result,up,down) VALUES
 (1,$1,$2,'a','Example.com.',1,1,1,'closed',10,20),(2,$1,$2,'a','example.com',2,1,1,'closed',100,200),(3,$1,$2,'a','example.com',0,1,1,'closed',4,5)`, since.Add(-48*time.Hour), now.Add(-time.Second))
	exec(`INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES ($1,1,1,'EXAMPLE.com.',false,10,20,1),($1,1,1,'example.com',false,2,3,1),($1,1,1,'otherexample.com',false,100,200,1)`, now.Truncate(time.Minute))
	if err := db.IgnoreDomainProbe(ctx, "ignored.example", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 102; i++ {
		if err := db.UpsertDomainProbe(ctx, DomainProbe{Domain: "EXAMPLE.com.", Status: "open", CheckedAt: now.Add(time.Duration(i-102) * time.Second).UnixMilli()}); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM domain_probe_history WHERE domain='example.com'`).Scan(&count); err != nil || count != 100 {
		t.Fatalf("history count %d: %v", count, err)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM domain_probe_history WHERE domain='ignored.example'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("ignore fabricated history %d: %v", count, err)
	}
	events, more, err := db.DomainEvents(ctx, "Example.COM.", "all", 1, 1, since, now, 1, 0)
	if err != nil || !more || len(events) != 1 {
		t.Fatalf("first page %+v %v %v", events, more, err)
	}
	next, _, err := db.DomainEvents(ctx, "example.com", "all", 1, 1, since, now, 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range append(events, next...) {
		if e.GroupID != 1 || e.NodeID != 1 {
			t.Fatalf("scope leak %+v", e)
		}
	}
	evidence, truncated, err := db.DomainEvidence(ctx, "EXAMPLE.COM.", 1, 1, since, now)
	if err != nil || truncated {
		t.Fatalf("evidence: %v %v", truncated, err)
	}
	if len(evidence) != 2 {
		t.Fatalf("evidence %+v", evidence)
	}
	for _, e := range evidence {
		if e.GroupID == 1 && (e.Queries != 1 || e.L7Conns != 1 || e.BytesUp != 10 || e.FirstConn >= since.UnixMilli()) {
			t.Fatalf("scoped evidence %+v", e)
		}
		if e.GroupID == 0 && e.BytesUp != 4 {
			t.Fatalf("unknown evidence %+v", e)
		}
	}
	page, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: since, To: now.Add(time.Minute), Exact: "Example.COM."})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Dest != "example.com" || page.Items[0].Up != 12 {
		t.Fatalf("traffic %+v", page)
	}
}

func TestDomainEventsJSONMapping(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,rcode) VALUES (1,$1,'client','example.test',1,0)`, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, result, want string }{
		{"applied", `{"persisted":true,"applied":true,"partial":false}`, "applied"},
		{"partial", `{"persisted":true,"applied":false,"partial":true}`, "partial"},
		{"persisted", `{"persisted":true,"applied":false,"partial":false}`, "persisted"},
		{"unknown", `{}`, "unknown"},
		{"null", `null`, "unknown"},
	} {
		if _, err := db.Pool.Exec(ctx, `INSERT INTO policy_reviews(id,actor,domain,action,fingerprint,before_revision,result,created_at) VALUES($1,'operator','example.test','ignore','f','r',$2::jsonb,$3)`, tc.id, tc.result, now); err != nil {
			t.Fatal(err)
		}
	}
	events, more, err := db.DomainEvents(ctx, "example.test", "all", 0, 0, now.Add(-time.Hour), now.Add(time.Hour), 25, 0)
	if err != nil || more || len(events) != 6 {
		t.Fatalf("events=%+v more=%v err=%v", events, more, err)
	}
	statuses := map[string]string{"applied": "applied", "partial": "partial", "persisted": "persisted", "unknown": "unknown", "null": "unknown"}
	for _, event := range events {
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		var roundtrip DomainEvent
		if err = json.Unmarshal(raw, &roundtrip); err != nil {
			t.Fatal(err)
		}
		if event.Kind == "dns" {
			if string(fields["rcode"]) != "0" || roundtrip.Rcode == nil || *roundtrip.Rcode != 0 {
				t.Fatalf("DNS zero rcode lost: %s", raw)
			}
		} else {
			if _, ok := fields["rcode"]; ok {
				t.Fatalf("non-DNS rcode emitted: %s", raw)
			}
			if want, ok := statuses[event.OperationID]; !ok || event.Status != want || roundtrip.Status != want {
				t.Fatalf("decision status: %s", raw)
			}
			delete(statuses, event.OperationID)
		}
	}
	if len(statuses) != 0 {
		t.Fatalf("missing decisions: %v", statuses)
	}
}

func TestDomainEvidenceOverlappingConnections(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	// Keep the fixture within the active TimescaleDB retention window.
	now := time.Now().UTC().Truncate(time.Second)
	dns := now.Add(-time.Hour)
	_, err := db.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer) VALUES
 (1,$1,'a','example.test',1,1,1,1,0,'1.2.3.4'),(2,$1,'a','example.test',1,2,1,1,0,'1.2.3.4'),(3,$2,'a','example.test',1,1,1,1,3,'')`, dns, dns.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,client,dest,group_id,node_id,layer,result,up,down) VALUES
 (1,$1,$2,'a','example.test',1,1,1,'closed',100,100),
 (2,$3,$4,'a','example.test',1,1,1,'failed',0,0),
 (3,$1,$4,'a','example.test',2,1,1,'closed',7,8),
 (4,$3,$5,'a','example.test',1,1,1,'closed',900,900),
 (5,$3,$4,'a','example.test',0,1,1,'closed',3,4),
 (6,$1,$2,'b','example.test',1,1,1,'closed',5,6)`, dns.Add(-time.Hour), dns.Add(-time.Minute), dns.Add(time.Minute), dns.Add(2*time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rows, truncated, err := db.DomainEvidence(ctx, "example.test", 1, 1, now.Add(-3*time.Hour), now)
	if err != nil || truncated {
		t.Fatalf("evidence: %v %v", truncated, err)
	}
	got := map[string]DomainScopeRow{}
	for _, r := range rows {
		got[fmt.Sprintf("%s/%d", r.Client, r.GroupID)] = r
	}
	if r := got["a/1"]; r.Queries != 1 || r.L7Conns != 0 || r.L7Failed != 1 || r.BytesUp != 0 {
		t.Fatalf("scoped: %+v", r)
	}
	if r := got["a/0"]; r.L7Conns != 1 || r.BytesUp != 3 {
		t.Fatalf("unscoped: %+v", r)
	}
	if r := got["b/1"]; r.L7Conns != 1 || r.Queries != 0 {
		t.Fatalf("connection only: %+v", r)
	}
	if len(got) != 3 {
		t.Fatalf("group isolation: %+v", got)
	}
	rows, _, err = db.DomainEvidence(ctx, "example.test", 2, 1, now.Add(-3*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.GroupID == 2 && (r.L7Conns != 1 || r.FirstConn >= r.FirstDNS || r.BytesUp != 7) {
			t.Fatalf("long stream: %+v", r)
		}
	}
}
