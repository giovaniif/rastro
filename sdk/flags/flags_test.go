package flags

import (
	"fmt"
	"testing"
)

func TestRollout(t *testing.T) {
	f := Flag{Key: "test", Enabled: true, Rules: []Rule{{Group: "beta", Conditions: []Condition{{"points", "gte", float64(5)}, {"subscribed", "eq", true}}, Percent: 25}, {Group: "other", Percent: 100}}}
	if err := (Config{Flags: []Flag{f}}).Validate(); err != nil {
		t.Fatal(err)
	}
	count := 0
	for i := range 10000 {
		u := Subject{fmt.Sprint(i), []string{"beta", "other"}, map[string]any{"points": 6, "subscribed": true}}
		d := f.Decide(u)
		if d.Rule != 1 || d != f.Decide(u) {
			t.Fatal("unstable or fallthrough")
		}
		if d.Enabled {
			count++
		}
		for _, p := range []int{0, 50, 100} {
			f.Rules[0].Percent = p
			next := f.Decide(u)
			if d.Bucket != next.Bucket || p == 0 && next.Enabled || p == 100 && !next.Enabled || p == 50 && d.Enabled && !next.Enabled {
				t.Fatal(p)
			}
		}
		f.Rules[0].Percent = 25
	}
	if count < 2200 || count > 2800 {
		t.Fatal(count)
	}
	for _, s := range []Subject{{}, {ID: "1", Groups: []string{"beta"}}, {ID: "1", Properties: map[string]any{"points": 9, "subscribed": true}}, {ID: "1", Groups: []string{"beta"}, Properties: map[string]any{"points": "6", "subscribed": true}}} {
		if f.Decide(s).Enabled {
			t.Fatal("unexpected match")
		}
	}
	f.Enabled = false
	if f.Decide(Subject{ID: "1", Groups: []string{"other"}}).Enabled {
		t.Fatal("disabled")
	}
}
func TestValidation(t *testing.T) {
	for _, r := range []Rule{{Percent: -1}, {Percent: 101}, {Group: "bad group"}, {Conditions: []Condition{{"a", "unknown", true}}}, {Conditions: []Condition{{"a", "gt", "7"}}}} {
		if (Config{Flags: []Flag{{Key: "abc", Rules: []Rule{r}}}}).Validate() == nil {
			t.Fatal(r)
		}
	}
	for _, op := range []string{"eq", "neq", "exists", "contains", "prefix", "lte", "gte", "lt", "gt"} {
		if (Condition{"prop", op, "x"}).matches(map[string]any{}) {
			t.Fatal(op)
		}
	}
}
