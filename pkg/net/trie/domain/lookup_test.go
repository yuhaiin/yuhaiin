package domain

import "testing"

func TestLookupMostSpecific(t *testing.T) {
	root := NewTrie[string]()
	for _, v := range [][2]string{
		{"*.baidu.com", "sub_baidu"},
		{"www.baidu.com", "www_baidu"},
		{"last.baidu.*", "last_baidu"},
		{"*.baidu.*", "any_baidu"},
		{"www.google.com", "www_google"},
		{"163.com", "163"},
		{"*.google.com", "google"},
		{"*.dl.google.com", "google_dl"},
		{"api.sec.miui.*", "ad_miui"},
		{"*.miui.com", "miui"},
		{"*.x.*", "x_all"},
		{"*.x.com", "x_com"},
		{"www.x.*", "www_x"},
		// Both forms of one name coexist in either insertion order.
		{"exact.test", "exact"},
		{"*.exact.test", "wildcard"},
		{"*.wild.test", "wildcard"},
		{"wild.test", "exact"},
		// The last mark of a pattern wins.
		{"twice.test", "first"},
		{"twice.test", "second"},
	} {
		root.Insert(v[0], v[1])
	}

	for domain, want := range map[string]string{
		"www.baidu.com":        "www_baidu",
		"last.baidu.com.cn":    "last_baidu",
		"test.test2.baidu.com": "sub_baidu",
		"www.baidu.cn":         "any_baidu",
		"www.google.com":       "www_google",
		"www.google.cn":        "",
		"music.163.com":        "",
		"163.com":              "163",
		"www.x.google.com":     "google",
		"dl.google.com":        "google_dl",
		"api.sec.miui.com":     "miui",
		"api.sec.miui.net":     "ad_miui",
		"a.x.x.net":            "x_all",
		"a.x.com":              "x_com",
		"www.x.z":              "www_x",
		"exact.test":           "exact",
		"a.exact.test":         "wildcard",
		"wild.test":            "exact",
		"a.wild.test":          "wildcard",
		"twice.test":           "second",
		"":                     "",
		"unknown":              "",
	} {
		got, ok := root.Lookup(domain)
		if got != want || ok != (want != "") {
			t.Errorf("Lookup(%q) = %q, %v; want %q", domain, got, ok, want)
		}
		if found := len(root.SearchString(domain)) != 0; found != ok {
			t.Errorf("SearchString(%q) found = %v, Lookup found = %v", domain, found, ok)
		}
	}
}
