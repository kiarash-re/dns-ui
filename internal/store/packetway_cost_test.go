package store

import (
	"testing"
	"time"
)

func TestPacketwayProjectedBytes(t *testing.T) {
	start := time.Date(2024, 4, 1, 0, 0, 0, 0, time.UTC)
	days := make([]PacketwayDailyUsage, 10)
	for i := range days {
		days[i] = PacketwayDailyUsage{start.AddDate(0, 0, i), 10_000_000_000}
	}
	got, err := PacketwayProjectedBytes(start, start.AddDate(0, 1, 0), start.AddDate(0, 0, 10), days)
	if err != nil || got.RatString() != "300000000000" {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err = PacketwayProjectedBytes(start, start.AddDate(0, 1, 0), start.AddDate(0, 0, 10), days[1:]); err == nil {
		t.Fatal("missing day accepted")
	}
}
func TestPacketwayProjectedBytesLeapDay(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2024, 2, 28, 0, 0, 0, 0, loc)
	got, err := PacketwayProjectedBytes(start, start.AddDate(0, 0, 3), start.AddDate(0, 0, 1), []PacketwayDailyUsage{{start, 10}})
	if err != nil || got.RatString() != "30" {
		t.Fatalf("got %v, %v", got, err)
	}
}
