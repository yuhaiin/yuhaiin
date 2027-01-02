package httpapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	managementpermission "github.com/Asutorufa/yuhaiin/pkg/management/permission"
	"github.com/Asutorufa/yuhaiin/pkg/s3"
)

type recoveryImportHTTPStub struct {
	BackupController
	uploads, previews int
}

func (*recoveryImportHTTPStub) RecoveryImports(context.Context) ([]contractrecovery.Import, error) {
	return []contractrecovery.Import{}, nil
}
func (s *recoveryImportHTTPStub) UploadRecoveryImport(_ context.Context, body io.ReadCloser, _ int64) (contractrecovery.Import, error) {
	s.uploads++
	defer body.Close()
	_, err := io.Copy(io.Discard, body)
	return contractrecovery.Import{ID: "fixture", State: "uploaded"}, err
}
func (s *recoveryImportHTTPStub) PreviewRecoveryImport(context.Context, contractrecovery.ImportPreviewRequest) (contractrecovery.Import, error) {
	s.previews++
	return contractrecovery.Import{ID: "fixture", State: "previewed"}, nil
}
func (*recoveryImportHTTPStub) DiscardRecoveryImport(context.Context, string) error { return nil }

func (*recoveryImportHTTPStub) RecoveryRestoreStatus(context.Context) (contractrecovery.RestoreStatus, error) {
	return contractrecovery.RestoreStatus{Result: &contractrecovery.RestoreResult{State: "rolled_back", AdoptStartup: true}}, nil
}

func TestRecoveryRestoreReporterUsesBackupManageAndDistinguishesRollback(t *testing.T) {
	if endpointsByName["backup.recovery.restore.status"].permission != managementpermission.BackupManage {
		t.Fatal("restore metadata is not protected by BackupManage")
	}
	services := Services{Backup: new(recoveryImportHTTPStub)}
	request := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/backup.recovery.restore.status", strings.NewReader("{}"))
	response := httptest.NewRecorder()
	if err := serveEndpoint(services, "backup.recovery.restore.status", response, request); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"rolled_back"`) || !strings.Contains(response.Body.String(), `"adoptStartup":true`) {
		t.Fatal("restore reporter lost rollback/startup status", response.Code, response.Body.String())
	}
}

func TestRecoveryImportHTTPRejectsWrongTypeAndDeclaredOversizeBeforeReading(t *testing.T) {
	for _, fault := range []string{"type", "size", "none"} {
		t.Run(fault, func(t *testing.T) {
			owner := new(recoveryImportHTTPStub)
			request := httptest.NewRequest(http.MethodPost, "/api/v2/backup/recovery/imports", strings.NewReader("ciphertext"))
			request.Header.Set("Content-Type", "application/octet-stream")
			want := http.StatusOK
			switch fault {
			case "type":
				request.Header.Set("Content-Type", "application/json")
				want = http.StatusUnsupportedMediaType
			case "size":
				request.ContentLength = s3.MaxObjectBytes + 1
				want = http.StatusRequestEntityTooLarge
			}
			response := httptest.NewRecorder()
			api := rpcAPI{services: Services{Backup: owner}}
			if err := api.recoveryImportUpload(response, request); err != nil {
				t.Fatal(err)
			}
			if response.Code != want || (fault != "none" && owner.uploads != 0) {
				t.Fatal("invalid upload reached the controller", response.Code, owner.uploads)
			}
		})
	}
}

func TestRecoveryImportPreviewRequestHasIndependentSecretBodyLimit(t *testing.T) {
	owner := new(recoveryImportHTTPStub)
	services := Services{Backup: owner}
	for _, length := range []int{17 << 10, 32} {
		body := `{"id":"fixture","mode":"original","identity":"` + strings.Repeat("x", length) + `"}`
		request := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/backup.recovery.import.preview", strings.NewReader(body))
		response := httptest.NewRecorder()
		if err := serveEndpoint(services, "backup.recovery.import.preview", response, request); err != nil {
			t.Fatal(err)
		}
		if length > 16<<10 {
			if response.Code != http.StatusBadRequest || owner.previews != 0 {
				t.Fatal("oversized private input reached the controller")
			}
		} else if response.Code != http.StatusOK || owner.previews != 1 {
			t.Fatal("bounded preview request was rejected")
		}
	}
}

func (s *recoveryImportHTTPStub) ActivateRecoveryImport(_ context.Context, request contractrecovery.ImportActivateRequest) (contractrecovery.Import, error) {
	s.previews++
	return contractrecovery.Import{ID: request.ID, PreviewID: request.PreviewID, State: "activating"}, nil
}

func TestRecoveryActivationIsPermissionGatedBoundedAdmission(t *testing.T) {
	if endpointsByName["backup.recovery.import.activate"].permission != managementpermission.BackupManage {
		t.Fatal("destructive activation bypasses BackupManage")
	}
	owner := new(recoveryImportHTTPStub)
	services := Services{Backup: owner}
	for _, body := range []string{`{"id":"fixture","confirmed":true,"previewId":"` + strings.Repeat("x", 17<<10) + `"}`, `{"id":"fixture","previewId":"revision"}`} {
		request := httptest.NewRequest(http.MethodPost, "/api/v2/rpc/backup.recovery.import.activate", strings.NewReader(body))
		response := httptest.NewRecorder()
		if err := serveEndpoint(services, "backup.recovery.import.activate", response, request); err != nil {
			t.Fatal(err)
		}
		if len(body) > 16<<10 {
			if response.Code != http.StatusBadRequest || owner.previews != 0 {
				t.Fatal("oversized consent reached activation", response.Code)
			}
		} else if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"activating"`) || strings.Contains(response.Body.String(), `"state":"committed"`) {
			t.Fatal("API invented completion instead of returning admission", response.Code)
		}
	}
}
