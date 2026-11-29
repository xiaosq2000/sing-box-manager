package diagnostic

import (
	"reflect"
	"testing"
)

func TestCategorizedPresets(t *testing.T) {
	china, err := Preset("china")
	if err != nil || len(china) != 8 {
		t.Fatalf("china = %d, %v", len(china), err)
	}
	global, err := Preset("global")
	if err != nil || len(global) != 9 {
		t.Fatalf("global = %d, %v", len(global), err)
	}
	ai, err := Preset("ai")
	if err != nil || len(ai) != 3 {
		t.Fatalf("ai = %d, %v", len(ai), err)
	}
	def, err := Preset("default")
	if err != nil || len(def) != 17 || !reflect.DeepEqual(def, append(append([]Target{}, china...), global...)) {
		t.Fatalf("default = %d, %v", len(def), err)
	}
	all, err := Preset("all")
	if err != nil || len(all) != 20 || !reflect.DeepEqual(all, append(append([]Target{}, def...), ai...)) {
		t.Fatalf("all = %d, %v", len(all), err)
	}
	def[0].URL = "https://changed.test/"
	again, _ := Preset("default")
	if again[0].URL == "https://changed.test/" {
		t.Fatal("caller modified shared preset")
	}
	if _, err := Preset("unknown"); err == nil {
		t.Fatal("accepted unknown preset")
	}
}

func TestTargetCategoryAndParseTarget(t *testing.T) {
	for _, tc := range []struct {
		target Target
		want   string
	}{
		{Target{ID: "baidu", URL: "https://www.baidu.com/favicon.ico"}, "china"},
		{Target{ID: "old-id", URL: "https://www.google.com/favicon.ico"}, "global"},
		{Target{ID: "chatgpt", URL: "https://chatgpt.com/"}, "ai"},
		{Target{ID: "custom", URL: "https://fixture.test/"}, "custom"},
	} {
		if got := TargetCategory(tc.target); got != tc.want {
			t.Errorf("%+v: category = %q, want %q", tc.target, got, tc.want)
		}
	}
	if _, err := ParseTarget("https://example.com/check"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://example.com/", "https://localhost/", "https://127.0.0.1/", "https://user:pw@example.com/", "https://10.0.0.1/"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("accepted invalid target %q", bad)
		}
	}
}
