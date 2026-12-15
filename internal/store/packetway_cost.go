package store

import (
	"errors"
	"math/big"
	"sort"
	"time"
)

// PacketwayCostV1 is the private exchange format. A nil savings value means
// that no reconciled savings estimate is available.
type PacketwayCostV1 struct {
	SchemaVersion    int       `json:"schema_version"`
	GroupID          int64     `json:"group_id"`
	EdgeID           int64     `json:"edge_id"`
	Hostname         string    `json:"hostname"`
	PeriodStart      time.Time `json:"period_start"`
	PeriodEnd        time.Time `json:"period_end"`
	BillableBytes    int64     `json:"billable_bytes"`
	Currency         string    `json:"currency"`
	EstimatedSavings *string   `json:"estimated_savings"`
}

// PacketwayDailyUsage contains a complete local calendar day. Missing days
// must not be passed as zero: they make the forecast unavailable.
type PacketwayDailyUsage struct {
	Day   time.Time
	Bytes int64
}

// PacketwayProjectedBytes projects from consecutive complete days in the
// current cycle. Today is included once among the remaining calendar days.
func PacketwayProjectedBytes(start, end, today time.Time, days []PacketwayDailyUsage) (*big.Rat, error) {
	loc := start.Location()
	date := func(t time.Time) time.Time {
		t = t.In(loc)
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	}
	start, end, today = date(start), date(end), date(today)
	if !start.Before(end) || today.Before(start) || !today.Before(end) {
		return nil, errors.New("invalid billing cycle")
	}
	sorted := append([]PacketwayDailyUsage(nil), days...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Day.Before(sorted[j].Day) })
	completed := new(big.Int)
	for i, d := range sorted {
		if d.Bytes < 0 || !date(d.Day).Equal(start.AddDate(0, 0, i)) || !date(d.Day).Before(today) {
			return nil, errors.New("incomplete or duplicate daily coverage")
		}
		completed.Add(completed, big.NewInt(d.Bytes))
	}
	if !start.AddDate(0, 0, len(sorted)).Equal(today) || len(sorted) == 0 {
		return nil, errors.New("insufficient daily coverage")
	}
	count := 7
	if len(sorted) < count {
		count = len(sorted)
	}
	recent := new(big.Int)
	for _, d := range sorted[len(sorted)-count:] {
		recent.Add(recent, big.NewInt(d.Bytes))
	}
	remaining := int64(0)
	for day := today; day.Before(end); day = day.AddDate(0, 0, 1) {
		remaining++
	}
	return new(big.Rat).Add(new(big.Rat).SetInt(completed), new(big.Rat).SetFrac(new(big.Int).Mul(recent, big.NewInt(remaining)), big.NewInt(int64(count)))), nil
}
