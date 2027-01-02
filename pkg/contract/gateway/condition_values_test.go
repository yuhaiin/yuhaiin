package gateway

import (
	json "encoding/json/v2"
	"reflect"
	"testing"
)

func TestNormalizeConditionMigratesLegacyValuesRecursively(t *testing.T) {
	var old Condition
	if err := json.Unmarshal([]byte(`{"all":[{"field":"path","operator":"prefix","value":"/api/"},{"not":{"field":"host","value":"blocked.example"}}]}`), &old); err != nil {
		t.Fatal(err)
	}
	migrated := NormalizeCondition(old)
	if !reflect.DeepEqual(migrated.All[0].Values, []string{"/api/"}) ||
		!reflect.DeepEqual(migrated.All[1].Not.Values, []string{"blocked.example"}) {
		t.Fatalf("legacy values lost: %+v", migrated)
	}
	if migrated.All[0].Value != "" || migrated.All[1].Not.Value != "" {
		t.Fatalf("legacy value survived normalization: %+v", migrated)
	}
	data, err := json.Marshal(migrated)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "" {
		t.Fatal("empty JSON")
	}
	var again Condition
	if err := json.Unmarshal(data, &again); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, migrated) {
		t.Fatalf("round trip changed values: %+v", again)
	}
	// The legacy draft remains unchanged.
	if old.All[0].Value != "/api/" {
		t.Fatal("normalization mutated input")
	}
}
