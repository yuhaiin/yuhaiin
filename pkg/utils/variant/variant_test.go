package variant

import (
	"strings"
	"testing"
)

type text struct{ Value string }
type note text
type shape struct {
	Note   string `json:"note_id"`
	Type   string `json:"type"`
	Text   *text  `json:"text,omitzero"`
	Memo   *text  `json:"memo,omitzero"`
	Number *int   `json:"number"`
}

var shapes = Of[shape]("shape")

func TestUnion(t *testing.T) {
	for name, value := range map[string]any{"value": Pointer(note{"a"}), "pointer": Pointer(&note{"a"})} {
		x := shapes.Make("memo", value)
		if x.Type != "memo" || x.Memo == nil || x.Memo.Value != "a" || x.Text != nil {
			t.Fatalf("%s: %+v", name, x)
		}
		if active, err := shapes.Active(x); err != nil || active != any(x.Memo) {
			t.Fatalf("%s: %v, %v", name, active, err)
		}
	}
	if empty, ok := Pointer((*text)(nil)).(*text); !ok || empty == nil {
		t.Fatal("nil pointer must stand for an empty object")
	}
	for want, x := range map[string]shape{
		`unknown shape type "note_id"`: {Type: "note_id"},
		`unknown shape type ""`:        {Text: &text{}},
		"missing its text object":      {Type: "text", Memo: &text{}},
		"also has a memo object":       {Type: "text", Text: &text{}, Memo: &text{}},
	} {
		if _, err := shapes.Active(x); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}
