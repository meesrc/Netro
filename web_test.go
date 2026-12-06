package main

import (
	"slices"
	"testing"
)

func TestWebFlags(t *testing.T) {
	for _, c := range []struct {
		args   []string
		web    bool
		listen string
	}{
		{nil, false, defaultWebAddr},
		{[]string{"-psn_0_12345"}, false, defaultWebAddr}, // what a desktop may pass
		{[]string{"-web"}, true, defaultWebAddr},
		{[]string{"--web"}, true, defaultWebAddr},
		{[]string{"-web=false"}, false, defaultWebAddr},
		{[]string{"-web", "-listen", "0.0.0.0:9000"}, true, "0.0.0.0:9000"},
		{[]string{"--listen=:8080", "-web"}, true, ":8080"},
		{[]string{"web"}, false, defaultWebAddr},
	} {
		if o := webFlags(c.args); o.web != c.web || o.listen != c.listen || !o.open || o.hosts != nil {
			t.Errorf("%v: %+v", c.args, o)
		}
	}
	o := webFlags([]string{"-web", "-no-browser", "-host", "Proxy.Example", "--host=b.example"})
	if o.open || !slices.Equal(o.hosts, []string{"proxy.example", "b.example"}) {
		t.Errorf("%+v", o)
	}
}
