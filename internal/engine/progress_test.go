package engine

import (
	"testing"
	"time"
)

func TestTrackerSnapshot(t *testing.T) {
	tr := &tracker{}
	tr.setPhase(StatusDownloading, 1000, false, 200) // resumed at 200
	tr.started = time.Now().Add(-4 * time.Second)
	tr.setDone(600)
	p := tr.snapshot()
	if p.Percent != 60 || p.RateBps < 99 || p.RateBps > 101 || p.ETASeconds != 4 {
		t.Fatalf("download: %+v", p)
	}
	// Estimates never reach 100 % before the phase ends.
	tr.setPhase(StatusScanning, 1000, true, 0)
	tr.setDone(1500)
	if p := tr.snapshot(); p.Percent != 99 || !p.Estimated {
		t.Fatalf("estimate: %+v", p)
	}
	// Unknown total: indeterminate.
	tr.setPhase(StatusScanning, 0, true, 0)
	tr.setDone(10)
	if p := tr.snapshot(); p.Percent != -1 || p.ETASeconds != -1 {
		t.Fatalf("unknown total: %+v", p)
	}
}

// Many small files: the share of files done drives percent and remaining
// time, not the (low) byte rate.
func TestTrackerItems(t *testing.T) {
	tr := &tracker{}
	tr.setPhase(StatusIngesting, 10<<30, false, 0) // 10 GiB package
	tr.setItems(0, 100000)
	tr.started = time.Now().Add(-10 * time.Second)
	tr.setDone(1 << 20)    // only 1 MiB read so far ...
	tr.setItemsDone(50000) // ... but half of the files are done
	p := tr.snapshot()
	if p.Percent != 50 || p.ETASeconds < 9 || p.ETASeconds > 11 {
		t.Fatalf("items progress: %+v", p)
	}
}
