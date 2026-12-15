package webui

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

type fake struct {
	saved thing
	gate  *gate
}

type thing struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func (f *fake) Save(t thing, twice bool) (thing, error) {
	if t.Name == "" {
		return t, errors.New("name is required")
	}
	if twice {
		t.N *= 2
	}
	f.saved = t
	return t, nil
}
func (f *fake) Count() int             { return 3 }
func (f *fake) Clear()                 { f.saved = thing{} }
func (f *fake) Fail() error            { return errors.New("no") }
func (f *fake) ServiceShutdown() error { panic("the life cycle is not for pages") }

// SetLogin is what the settings page calls; the fake keeps it in the gate.
func (f *fake) SetLogin(on bool, user, pass string) error {
	f.gate.on, f.gate.user, f.gate.pass = on, user, pass
	return nil
}

type gate struct {
	on         bool
	user, pass string
}

func (g *gate) LoginRequired() bool { return g.on }
func (g *gate) LoginStamp() string  { return g.user + ":" + g.pass }
func (g *gate) CheckLogin(user, pass string) error {
	if g.on && (user != g.user || pass != g.pass) {
		return errors.New("wrong username or password")
	}
	return nil
}

// With a login set, the pages load for anybody and the calls need a session.
func TestServerWithLogin(t *testing.T) {
	g := &gate{on: true, user: "admin", pass: "secret"}
	target := &fake{gate: g}
	assets := fstest.MapFS{"index.html": {Data: []byte("<p>the page</p>")}}
	s, err := New(target, assets, filepath.Join(t.TempDir(), "token"), g)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	if strings.Contains(s.URL("h:1"), "token") {
		t.Errorf("the address carries the token: %s", s.URL("h:1"))
	}
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	call := func(c *http.Client, method string, args ...any) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"method": method, "args": append([]any{}, args...)})
		resp, err := c.Post(srv.URL+"/api/call", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(out))
	}
	status := func(c *http.Client, path string) int {
		t.Helper()
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := status(browser, "/"); code != 200 {
		t.Errorf("the page: %d", code)
	}
	if code, out := call(browser, "LoginState"); code != 200 || out != `{"result":{"required":true,"unlocked":false}}` {
		t.Errorf("state before: %d %s", code, out)
	}
	if code, _ := call(browser, "Count"); code != http.StatusUnauthorized {
		t.Errorf("a call without a session: %d", code)
	}
	if code := status(browser, "/api/events"); code != http.StatusUnauthorized {
		t.Errorf("events without a session: %d", code)
	}
	if code, out := call(browser, "Login", "admin", "nope"); code != http.StatusUnprocessableEntity || !strings.Contains(out, "wrong") {
		t.Errorf("a wrong password: %d %s", code, out)
	}
	if code, _ := call(browser, "Count"); code != http.StatusUnauthorized {
		t.Errorf("a call after a wrong password: %d", code)
	}
	if code, out := call(browser, "Login", "admin", "secret"); code != 200 {
		t.Errorf("signing in: %d %s", code, out)
	}
	if code, out := call(browser, "LoginState"); code != 200 || out != `{"result":{"required":true,"unlocked":true}}` {
		t.Errorf("state after: %d %s", code, out)
	}
	if code, out := call(browser, "Count"); code != 200 || out != `{"result":3}` {
		t.Errorf("a call with a session: %d %s", code, out)
	}

	// A second browser signs in; then the first changes the password: it
	// stays in, the other is out.
	jar2, _ := cookiejar.New(nil)
	other := &http.Client{Jar: jar2}
	call(other, "Login", "admin", "secret")
	if code, _ := call(other, "Count"); code != 200 {
		t.Fatalf("the second browser: %d", code)
	}
	if code, out := call(browser, "SetLogin", true, "admin", "changed"); code != 200 {
		t.Fatalf("changing the password: %d %s", code, out)
	}
	if code, _ := call(browser, "Count"); code != 200 {
		t.Errorf("whoever changed the password is out: %d", code)
	}
	if code, _ := call(other, "Count"); code != http.StatusUnauthorized {
		t.Errorf("the old session still works: %d", code)
	}

	// Switched off from the browser, the token takes over, and that browser has it.
	if code, _ := call(browser, "SetLogin", false, "", ""); code != 200 {
		t.Fatal("switching the login off")
	}
	if code, _ := call(browser, "Count"); code != 200 {
		t.Errorf("after switching it off: %d", code)
	}
	if code := status(other, "/"); code != http.StatusUnauthorized {
		t.Errorf("a browser without the token, with the login off: %d", code)
	}
}

func TestServer(t *testing.T) {
	target := &fake{}
	tokenFile := filepath.Join(t.TempDir(), "token")
	assets := fstest.MapFS{"index.html": {Data: []byte("<p>the page</p>")}, "js/main.js": {Data: []byte("1")}}
	s, err := New(target, assets, tokenFile, &gate{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	get := func(c *http.Client, path string) (int, string) {
		t.Helper()
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Without the token nothing is served, and a wrong one is refused.
	stranger := &http.Client{}
	for _, path := range []string{"/", "/js/main.js", "/wails/runtime.js", "/api/events"} {
		if code, _ := get(stranger, path); code != http.StatusUnauthorized {
			t.Errorf("%s without the token: %d", path, code)
		}
	}
	if code, _ := get(stranger, "/?token=wrong"); code != http.StatusForbidden {
		t.Errorf("a wrong token: %d", code)
	}

	// The printed address signs the browser in and leads to the page.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	if code, body := get(browser, strings.TrimPrefix(s.URL(host), srv.URL)); code != 200 || !strings.Contains(body, "the page") {
		t.Fatalf("the printed address: %d %q", code, body)
	}
	if code, body := get(browser, "/wails/runtime.js"); code != 200 || !strings.Contains(body, "export const Call") || !strings.Contains(body, "export const Events") {
		t.Errorf("the runtime: %d", code)
	}
	if code, body := get(browser, "/js/main.js"); code != 200 || body != "1" {
		t.Errorf("a file of the interface: %d %q", code, body)
	}

	call := func(origin, method string, args ...any) (int, map[string]json.RawMessage) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"method": method, "args": append([]any{}, args...)})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/call", strings.NewReader(string(body)))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]json.RawMessage
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, out := call(srv.URL, "Save", thing{Name: "a", N: 4}, true); code != 200 || string(out["result"]) != `{"name":"a","n":8}` || target.saved.N != 8 {
		t.Errorf("Save: %d %s", code, out["result"])
	}
	if code, out := call("", "Count"); code != 200 || string(out["result"]) != "3" {
		t.Errorf("Count: %d %s", code, out["result"])
	}
	if code, out := call("", "Clear"); code != 200 || string(out["result"]) != "null" || target.saved.Name != "" {
		t.Errorf("Clear: %d %s", code, out["result"])
	}
	for name, c := range map[string]struct {
		method string
		args   []any
		want   string
	}{
		"an error of the method":  {"Save", []any{thing{}, false}, "name is required"},
		"a method that only errs": {"Fail", nil, "no"},
		"too few arguments":       {"Save", []any{thing{Name: "a"}}, "takes 2 arguments"},
		"a wrong argument":        {"Save", []any{"text", false}, "argument 1"},
		"an unknown method":       {"Nope", nil, "unknown method"},
		"the life cycle":          {"ServiceShutdown", nil, "unknown method"},
	} {
		if code, out := call("", c.method, c.args...); code != http.StatusUnprocessableEntity || !strings.Contains(string(out["error"]), c.want) {
			t.Errorf("%s: %d %s", name, code, out["error"])
		}
	}
	// A name that is not this machine's (another site pointing at 127.0.0.1).
	rebound, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	rebound.Host = "evil.example"
	if resp, err := browser.Do(rebound); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("under a foreign name: %v %v", resp, err)
	}
	s.Hosts = []string{"proxy.example"}
	rebound.Host = "proxy.example"
	if resp, err := browser.Do(rebound); err != nil || resp.StatusCode == http.StatusForbidden {
		t.Errorf("under a name it was given: %v %v", resp, err)
	}
	// The token address leads to a place of this server only.
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := plain.Get(srv.URL + "//evil.example/?token=" + s.token); err != nil || resp.Header.Get("Location") != "/evil.example" {
		t.Errorf("redirect: %v %v", resp.Header.Get("Location"), err)
	}
	// Another site's page, with this browser's cookie.
	if code, _ := call("http://evil.example", "Count"); code != http.StatusForbidden {
		t.Errorf("a cross-site call: %d", code)
	}

	// Events reach an open page.
	resp, err := browser.Get(srv.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := make(chan string, 8)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") {
				lines <- sc.Text()
			}
		}
	}()
	deadline := time.After(3 * time.Second)
	for got := false; !got; {
		s.Emit("netro:status", map[string]any{"running": true})
		select {
		case line := <-lines:
			if line != `data: {"data":{"running":true},"name":"netro:status"}` {
				t.Errorf("the event: %s", line)
			}
			got = true
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatal("no event arrived")
		}
	}

	// The token is kept: the address is the same after a restart.
	again, err := New(target, assets, tokenFile, &gate{})
	if err != nil || again.URL(host) != s.URL(host) {
		t.Errorf("after a restart: %v", err)
	}
}

// Every answer tells the browser to run only this server's scripts and not
// to show the pages in another site's frame, whether it is let in or not.
func TestSecurityHeaders(t *testing.T) {
	g := &gate{}
	assets := fstest.MapFS{"index.html": {Data: []byte("<p>the page</p>")}}
	s, err := New(&fake{gate: g}, assets, filepath.Join(t.TempDir(), "token"), g)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	for _, path := range []string{"/", "/?token=" + s.token, "/wails/runtime.js"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: Content-Security-Policy %q", path, csp)
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %v", path, resp.Header)
		}
	}
}

// A session ends when it is not used for a while, and after a longer while
// in any case; only so many are kept.
func TestSessionsExpire(t *testing.T) {
	g := &gate{on: true, user: "admin", pass: "secret"}
	s, err := New(&fake{gate: g}, fstest.MapFS{}, filepath.Join(t.TempDir(), "token"), g)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }
	signIn := func() *http.Request {
		t.Helper()
		w := httptest.NewRecorder()
		s.startSession(w)
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		return r
	}

	r := signIn()
	now = now.Add(sessionIdle - time.Minute)
	if !s.signedIn(r) {
		t.Fatal("a session in use ended")
	}
	now = now.Add(sessionIdle + time.Minute)
	if s.signedIn(r) {
		t.Fatal("a session left unused did not end")
	}

	r = signIn()
	for used := time.Duration(0); used < sessionMax; used += sessionIdle / 2 {
		now = now.Add(sessionIdle / 2)
		s.signedIn(r)
	}
	now = now.Add(time.Minute)
	if s.signedIn(r) {
		t.Error("a session in use did not end after the longest time")
	}

	first := signIn()
	for range maxSessions + 10 {
		now = now.Add(time.Second)
		signIn()
	}
	if len(s.sessions) > maxSessions {
		t.Errorf("%d sessions kept", len(s.sessions))
	}
	if s.signedIn(first) {
		t.Error("the oldest session was kept rather than a newer one")
	}
}
