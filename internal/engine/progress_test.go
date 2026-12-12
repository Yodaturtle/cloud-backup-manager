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

func TestTrackerIngestSteps(t *testing.T) {
	tr := &tracker{}
	tr.setPhase(StatusIngesting, 1000, false, 0)
	tr.setStep("objects", true)
	tr.setItems(0, 10)
	tr.setDone(1000)
	tr.setItems(10, 10)
	if p := tr.snapshot(); p.Percent != 100 || p.Step != "objects" {
		t.Fatalf("objects: %+v", p)
	}
	// Later steps have no byte measure: the package bytes still read while
	// the manifest is stored must not show up.
	tr.setStep("manifest", false)
	tr.setDone(1200)
	tr.setItems(5000, 0)
	if p := tr.snapshot(); p.Percent != -1 || p.Done != 0 || p.Total != 0 || p.ItemsDone != 5000 || p.Step != "manifest" {
		t.Fatalf("manifest: %+v", p)
	}
	tr.setStep("verify", false)
	tr.setItems(25, 100)
	if p := tr.snapshot(); p.Percent != 25 || p.Step != "verify" {
		t.Fatalf("verify: %+v", p)
	}
	// A new phase clears the step.
	tr.setPhase(StatusCommitting, 0, false, 0)
	if p := tr.snapshot(); p.Step != "" || p.ItemsTotal != 0 {
		t.Fatalf("next phase: %+v", p)
	}
}
