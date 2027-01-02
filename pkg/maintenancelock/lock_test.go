package maintenancelock

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestWaitForOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		directory := t.TempDir()
		owner, err := Acquire(directory)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Wait(t.Context(), directory); err == nil {
			t.Fatal("a held lock was taken")
		}
		go func() {
			time.Sleep(time.Second)
			_ = owner.Close()
		}()
		next, err := Wait(t.Context(), directory)
		if err != nil {
			t.Fatal("the released lock was not taken", err)
		}
		_ = next.Close()
	})
}

func TestPendingUpdate(t *testing.T) {
	directory := t.TempDir()
	if err := GuardUpdate(directory); err != nil {
		t.Fatal(err)
	}
	for phase, want := range map[string]bool{
		"prepared": true, "swapping": true, "healthy": true, "manual_recovery": true, "from-a-later-version": true,
		"completed": false, "failed": false, "recovered": false,
	} {
		if err := os.WriteFile(filepath.Join(directory, Journal), []byte(`{"phase":"`+phase+`","backupJobId":"job"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		pending, job, err := PendingUpdate(directory)
		if err != nil || pending != want || (job == "job") != want || (GuardUpdate(directory) != nil) != want {
			t.Error(phase, pending, job, err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, Journal), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if GuardUpdate(directory) == nil {
		t.Fatal("an unreadable journal admitted maintenance")
	}
}
