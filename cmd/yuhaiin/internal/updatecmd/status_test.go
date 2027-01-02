package updatecmd

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"uuid"

	"github.com/Asutorufa/yuhaiin/pkg/update/compatibility"
	"github.com/Asutorufa/yuhaiin/pkg/update/maintenance"
)

func TestUpdateStatusReportsRecoverySteps(t *testing.T) {
	directory, binaries := t.TempDir(), t.TempDir()
	describe := func(name string) compatibility.Manifest {
		path := filepath.Join(binaries, name)
		if err := os.WriteFile(path, []byte(name), 0700); err != nil {
			t.Fatal(err)
		}
		m, err := compatibility.Describe(t.Context(), path, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	r := maintenance.Record{ID: uuid.New().String(), Source: describe("yuhaiin"), Target: describe("yuhaiin-update-x"), TargetPath: filepath.Join(binaries, "yuhaiin"), StagedPath: filepath.Join(binaries, "yuhaiin-update-x"), AllowNoPoint: true}
	if err := maintenance.Begin(t.Context(), directory, r); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"capturing", "backup_ready", "swapping", "starting", "manual_recovery"} {
		if err := maintenance.SetPhase(t.Context(), directory, r.ID, phase, "startup_failed_no_recovery_point"); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	if err := executeUpdateStatus([]string{"-path", directory}, &output); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Phase     string   `json:"phase"`
		ErrorCode string   `json:"errorCode"`
		NextSteps []string `json:"nextSteps"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err, output.String())
	}
	if report.Phase != "manual_recovery" || report.ErrorCode != "startup_failed_no_recovery_point" || !strings.Contains(strings.Join(report.NextSteps, "\n"), r.Source.SHA256) {
		t.Fatal("unexpected status", output.String())
	}
}
