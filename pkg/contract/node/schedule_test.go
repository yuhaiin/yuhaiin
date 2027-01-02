package node

import "testing"

func TestSelectorSchedulesApplyOverridesInOrder(t *testing.T) {
	const instance, own, test, target = "https://instance.example/f", "https://own.example/f", "https://test.example/f", "https://target.example/f"
	config := MonitoringConfig{Speed: SpeedSchedule{Enabled: true, Test: SpeedTestRequest{URL: instance, MaxBytes: 8 << 20}}}.Effective()
	for _, c := range []struct {
		name     string
		policy   SelectorPolicy
		url      string
		maxBytes int64
		enabled  bool
	}{
		{"instance", SelectorPolicy{}, instance, 8 << 20, true},
		{"target keeps the limits", SelectorPolicy{SpeedTarget: target}, target, 8 << 20, true},
		{"test replaces the limits", SelectorPolicy{SpeedTest: &SpeedTestRequest{MaxBytes: 4096}}, instance, 4096, true},
		{"own schedule", SelectorPolicy{PeriodicSpeed: &SpeedSchedule{Test: SpeedTestRequest{URL: own}}}, own, 0, false},
		{"test over own schedule", SelectorPolicy{PeriodicSpeed: &SpeedSchedule{Test: SpeedTestRequest{URL: own}}, SpeedTest: &SpeedTestRequest{URL: test}}, test, 0, false},
		{"target over test", SelectorPolicy{SpeedTarget: target, SpeedTest: &SpeedTestRequest{URL: test}}, target, 0, true},
	} {
		_, download, upload := config.SelectorSchedules(c.policy)
		if download.Test.URL != c.url || download.Test.MaxBytes != c.maxBytes || download.Enabled != c.enabled || download.Test.Direction != "download" {
			t.Errorf("%s: %+v", c.name, download)
		}
		if upload.Enabled || upload.Test.Direction != "upload" || upload.Test.AllowUpload {
			t.Errorf("%s: upload %+v", c.name, upload)
		}
	}
}
