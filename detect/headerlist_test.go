package detect

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHeaderValuesInListsAndAfterOtherHeaders(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const a, b = "Zx81kQp2Lm9vRt4W", "Hq0Nc6Yb3Ws7Rt4V"
	cases := []struct {
		line string
		want []string
	}{
		{`{'Cookie': ['theme=dark', "sid=a'` + a + `"]}`, []string{"a'" + a}},
		{`{"Cookie":"sid=a'` + a + `"}`, []string{"a'" + a}},
		{`Cookie: theme=dark Set-Cookie: sid=` + a + `; Path=/`, []string{a}},
		{`"Cookie": sid="` + a + `"; csrf=` + b, []string{a, b}},
		{`Authorization: ["Bearer ` + a + `", "Bearer ` + b + `"]`, []string{a, b}},
		{`{"Authorization":["Bearer ` + a + `","Bearer ` + b + `"]}`, []string{a, b}},
		{`X-Api-Key: ["` + a + `", "` + b + `"]`, []string{a, b}},
		{`x={\"X-Api-Key\":[\"` + a + `\",\"` + b + `\"]}`, []string{a, b}},
		{`X-Api-Key: ["[API-KEY-HEADER-1]", "[API-KEY-HEADER-2]"]`, nil},
		{`X-Api-Key: [API-KEY-HEADER-1]`, nil},
	}
	for _, c := range cases {
		var got []string
		for _, f := range d.Detect(c.line) {
			if c.line[f.Start:f.End] != f.Value {
				t.Errorf("%q: bad span for %q", c.line, f.Value)
			}
			got = append(got, f.Value)
		}
		slices.Sort(got)
		got = slices.Compact(got)
		want := slices.Sorted(slices.Values(c.want))
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", c.line, got, want)
		}
	}
}

func TestManyHeadersOnOneLine(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Cookie: a; ", "Cookie: ", "cookie=", "Set-Cookie: a, ", `Cookie: ["a", `} {
		start := time.Now()
		d.matchCookies(strings.Repeat(part, 20000), 1)
		d.matchHeaderLists(strings.Repeat(part, 20000), 1)
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%q took %v", part, took)
		}
	}
}
