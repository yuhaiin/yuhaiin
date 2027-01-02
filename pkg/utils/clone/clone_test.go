package clone

import (
	"reflect"
	"testing"
	"time"
)

type item struct {
	Name   string
	Tags   []string
	Next   *item
	Values map[string][]string
	Pairs  [2][]int
	Time   time.Time
	Empty  []string
	hidden int
}

func TestDeepDetachesEverything(t *testing.T) {
	build := func() []item {
		return []item{{
			Name: "a", Tags: []string{"x"}, Values: map[string][]string{"k": {"v"}}, Pairs: [2][]int{{1}, {2}},
			Next: &item{Tags: []string{"y"}}, Time: time.Unix(1, 0).UTC(), Empty: []string{}, hidden: 7,
		}}
	}
	source := build()
	copied := Deep(source)
	if !reflect.DeepEqual(copied, source) {
		t.Fatalf("copy differs: %+v", copied)
	}
	copied[0].Tags[0] = "changed"
	copied[0].Next.Tags[0] = "changed"
	copied[0].Values["k"][0] = "changed"
	copied[0].Values["new"] = nil
	copied[0].Pairs[1][0] = 9
	if !reflect.DeepEqual(source, build()) {
		t.Fatalf("copy shares state with its source: %+v", source)
	}
	if Deep[*item](nil) != nil || Deep([]string(nil)) != nil {
		t.Fatal("nil was not preserved")
	}
}
