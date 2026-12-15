package store

import (
	"context"
	"errors"
	"math/big"
	"regexp"
	"time"
)

type PacketwayTier struct {
	Until int64  `json:"until"`
	Price string `json:"price"`
}
type PacketwayTariff struct {
	FreeBypass bool             `json:"free_bypass,omitempty"`
	Provider   string           `json:"provider"`
	Edge       int64            `json:"edge_id"`
	Path       string           `json:"path"`
	Effective  string           `json:"effective"`
	Currency   string           `json:"currency"`
	Zone       string           `json:"timezone"`
	Cycle      int              `json:"cycle_day"`
	Unit       string           `json:"unit"`
	Included   int64            `json:"included"`
	Fixed      string           `json:"fixed"`
	Direction  string           `json:"direction"`
	Tiers      []PacketwayTier  `json:"tiers"`
	Budget     string           `json:"budget,omitempty"`
	Samples    map[string]int64 `json:"samples"`
}

var decimalPrice = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,8})?$`)
var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

func (t PacketwayTariff) Valid() bool {
	if t.Provider == "" || len(t.Provider) > 80 || t.Edge <= 0 || len(t.Path) > 128 || !currencyCode.MatchString(t.Currency) || t.Zone == "" || t.Zone == "Local" || t.Cycle < 1 || t.Cycle > 28 || (t.Unit != "GB" && t.Unit != "GiB") || t.Included < 0 || !decimalPrice.MatchString(t.Fixed) || (t.Budget != "" && !decimalPrice.MatchString(t.Budget)) || (t.Direction != "up" && t.Direction != "down" && t.Direction != "both") || len(t.Tiers) == 0 || len(t.Tiers) > 32 {
		return false
	}
	if _, err := time.LoadLocation(t.Zone); err != nil {
		return false
	}
	if _, err := time.Parse(time.DateOnly, t.Effective); err != nil {
		return false
	}
	var last int64
	for i, v := range t.Tiers {
		if !decimalPrice.MatchString(v.Price) || (i == len(t.Tiers)-1 && v.Until != 0) || (i < len(t.Tiers)-1 && v.Until <= last) {
			return false
		}
		last = v.Until
	}
	for d, b := range t.Samples {
		if _, err := time.Parse(time.DateOnly, d); err != nil || b < 0 {
			return false
		}
	}
	return true
}
func (t PacketwayTariff) unitBytes() int64 {
	if t.Unit == "GiB" {
		return 1 << 30
	}
	return 1e9
}
func (t PacketwayTariff) charge(bytes *big.Rat) *big.Rat {
	units := new(big.Rat).Quo(bytes, big.NewRat(t.unitBytes(), 1))
	units.Sub(units, big.NewRat(t.Included, 1))
	total, _ := new(big.Rat).SetString(t.Fixed)
	var prev int64
	for _, tier := range t.Tiers {
		if units.Sign() <= 0 {
			break
		}
		amount := new(big.Rat).Set(units)
		if limit := big.NewRat(tier.Until-prev, 1); tier.Until > 0 && amount.Cmp(limit) > 0 {
			amount = limit
		}
		rate, _ := new(big.Rat).SetString(tier.Price)
		total.Add(total, rate.Mul(rate, amount))
		units.Sub(units, amount)
		prev = tier.Until
	}
	return total
}

type PacketwayForecast struct {
	Provider  string           `json:"provider"`
	Path      string           `json:"path"`
	Currency  string           `json:"currency"`
	Start     string           `json:"cycle_start"`
	Daily     map[string]int64 `json:"daily"`
	Today     int64            `json:"today_bytes"`
	Actual    int64            `json:"actual_bytes"`
	Remaining string           `json:"remaining_bytes"`
	Projected string           `json:"projected_bytes,omitempty"`
	Charge    string           `json:"charge,omitempty"`
	Alert     bool             `json:"budget_alert"`
	Reason    string           `json:"reason,omitempty"`
}

// PacketwayMeter assigns a billable path to exactly one provider. A relay
// retry can receive a new panel ID. Collapse identical terminal events.
// No client address or credentials leave the database.
func (d *DB) PacketwayMeter(ctx context.Context, t PacketwayTariff, now time.Time, enabled bool) (PacketwayForecast, []PacketwayCostV1, error) {
	var f PacketwayForecast
	if !t.Valid() {
		return f, nil, errors.New("invalid tariff")
	}
	loc, _ := time.LoadLocation(t.Zone)
	now = now.In(loc)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	start := time.Date(now.Year(), now.Month(), t.Cycle, 0, 0, 0, 0, loc)
	if today.Before(start) {
		start = start.AddDate(0, -1, 0)
	}
	end := start.AddDate(0, 1, 0)
	f = PacketwayForecast{Provider: t.Provider, Path: t.Path, Currency: t.Currency, Start: start.Format(time.DateOnly), Daily: map[string]int64{}}
	rows, err := d.Pool.Query(ctx, `WITH records AS (
 SELECT DISTINCT ts,end_ts,client,client_id,layer,port,proto,result,up,down,group_id,lower(dest) host,
 CASE $5::text WHEN 'up' THEN up WHEN 'down' THEN down ELSE up+down END AS bytes
 FROM conn_logs WHERE node_id=$1 AND outbound_tag=$2 AND ts >= $3 AND ts < $4 AND end_ts IS NOT NULL
 )
 SELECT to_char(ts AT TIME ZONE $6,'YYYY-MM-DD'),group_id,host,sum(bytes)::bigint FROM records GROUP BY 1,2,3`, t.Edge, t.Path, start, now, t.Direction, t.Zone)
	if err != nil {
		return f, nil, err
	}
	defer rows.Close()
	var costs []PacketwayCostV1
	for rows.Next() {
		var day, host string
		var group, b int64
		if err := rows.Scan(&day, &group, &host, &b); err != nil {
			return f, nil, err
		}
		if b < 0 || f.Actual > 1<<63-1-b {
			return f, nil, errors.New("invalid metered total")
		}
		f.Daily[day] += b
		f.Actual += b
		if group > 0 && host != "" && day < today.Format(time.DateOnly) {
			date, _ := time.ParseInLocation(time.DateOnly, day, loc)
			costs = append(costs, PacketwayCostV1{SchemaVersion: 1, GroupID: group, EdgeID: t.Edge, Hostname: host, PeriodStart: date.UTC(), PeriodEnd: date.AddDate(0, 0, 1).UTC(), BillableBytes: b, Currency: t.Currency})
		}
	}
	if err := rows.Err(); err != nil {
		return f, nil, err
	}
	f.Today = f.Daily[today.Format(time.DateOnly)]
	allowance := new(big.Int).Mul(big.NewInt(t.Included), big.NewInt(t.unitBytes()))
	allowance.Sub(allowance, big.NewInt(f.Actual))
	if allowance.Sign() < 0 {
		allowance.SetInt64(0)
	}
	f.Remaining = allowance.String()
	if !enabled {
		f.Reason = "forecast_disabled"
		return f, nil, nil
	}
	if t.Effective > f.Start {
		f.Reason = "tariff_changed_during_cycle"
		return f, nil, nil
	}
	var complete []PacketwayDailyUsage
	for day := start; day.Before(today); day = day.AddDate(0, 0, 1) {
		k := day.Format(time.DateOnly)
		sample, ok := t.Samples[k]
		if !ok || sample != f.Daily[k] {
			f.Reason = "provider_reconciliation_unavailable"
			return f, nil, nil
		}
		f.Daily[k] = sample
		complete = append(complete, PacketwayDailyUsage{day, sample})
	}
	projected, err := PacketwayProjectedBytes(start, end, today, complete)
	if err != nil {
		f.Reason = "insufficient_coverage"
		return f, nil, nil
	}
	f.Projected = projected.FloatString(0)
	price := t.charge(projected)
	f.Charge = price.FloatString(2)
	// Only allocate variable charges when the operator confirms the alternate
	// path is unmetered. Allocate proportionally to avoid counting tiers twice.
	if t.FreeBypass && projected.Sign() > 0 {
		variable := new(big.Rat).Sub(price, t.charge(new(big.Rat)))
		for i := range costs {
			share := new(big.Rat).Quo(big.NewRat(costs[i].BillableBytes, 1), projected)
			savings := share.Mul(share, variable).FloatString(8)
			costs[i].EstimatedSavings = &savings
		}
	}
	if budget, ok := new(big.Rat).SetString(t.Budget); ok && price.Cmp(budget) >= 0 {
		f.Alert = true
	}
	return f, costs, nil
}
