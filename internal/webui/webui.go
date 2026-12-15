// Package webui serves the interface to a web browser instead of the app's
// own window (netro -web). The pages are the very same files; what differs
// is how they reach the backend. In the window that is the Wails runtime,
// which the pages import from /wails/runtime.js. Here that address serves a
// stand-in with the same two things the pages use: Call.ByName, done as an
// HTTP request, and Events.On, fed by a stream of server-sent events.
//
// Whoever can call the backend can read the servers' passwords and switch
// the system proxy, so it is not open to all. With a login set (Settings →
// Security) the pages ask for it, and calls need the session it gives.
// Without one every request needs the token: it is in the address the
// program prints (and opens), and is kept in a cookie from then on.
package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	cookieName    = "netro_token"
	sessionCookie = "netro_session"
)

// A session ends when it has not been used for sessionIdle, and in any case
// sessionMax after signing in; of the sessions only the latest maxSessions
// are kept.
const (
	sessionIdle = 24 * time.Hour
	sessionMax  = 30 * 24 * time.Hour
	maxSessions = 64
)

// securityHeaders go with every answer. The pages are files of this server
// only, with no inline script or style attribute, so they are told to run
// nothing else: a string that slipped into the markup unescaped could not
// run as script and reach the backend. Nor may another site show them in a
// frame, to make the user click what it hides.
var securityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Frame-Options":        "DENY",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy":        "no-referrer",
}

// session is a browser signed in with the login.
type session struct {
	stamp      string // the login stamp it was made under
	made, used time.Time
}

// Gate is the login of the interface, which the service keeps.
type Gate interface {
	LoginRequired() bool
	CheckLogin(username, password string) error
	// LoginStamp changes when the login does, which ends the sessions.
	LoginStamp() string
}

// Server serves the interface and the calls it makes.
type Server struct {
	target reflect.Value
	assets http.Handler
	token  string
	gate   Gate
	// Hosts are names, in lower case, this server may be addressed by on
	// this machine besides localhost: that of a reverse proxy in front of it.
	Hosts []string

	mu       sync.Mutex
	clients  map[chan []byte]struct{}
	sessions map[string]*session // by id
	now      func() time.Time    // time.Now, or a test's clock
}

// New returns a server for the methods of target (the service) and the
// files of the interface. The token is read from tokenFile, which is written
// when it is not there yet, so the address stays the same between runs.
func New(target any, assets fs.FS, tokenFile string, gate Gate) (*Server, error) {
	token, err := loadToken(tokenFile)
	if err != nil {
		return nil, err
	}
	return &Server{
		target:   reflect.ValueOf(target),
		assets:   http.FileServerFS(assets),
		token:    token,
		gate:     gate,
		clients:  map[chan []byte]struct{}{},
		sessions: map[string]*session{},
		now:      time.Now,
	}, nil
}

func loadToken(file string) (string, error) {
	if data, err := os.ReadFile(file); err == nil {
		if token := strings.TrimSpace(string(data)); len(token) >= 32 {
			return token, nil
		}
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("could not keep the access token: %w", err)
	}
	return token, nil
}

// URL is the address to open in a browser for the server listening on
// hostPort. It carries the token, unless there is a login to ask for.
func (s *Server) URL(hostPort string) string {
	if s.gate.LoginRequired() {
		return "http://" + hostPort + "/"
	}
	return "http://" + hostPort + "/?token=" + s.token
}

// signedIn reports whether the request comes with a session of the login
// as it is now, which has not expired.
func (s *Server) signedIn(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	stamp := s.gate.LoginStamp()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	one, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if one.stamp != stamp || s.expired(one, now) {
		delete(s.sessions, c.Value)
		return false
	}
	one.used = now
	return true
}

func (s *Server) expired(one *session, now time.Time) bool {
	return now.Sub(one.used) > sessionIdle || now.Sub(one.made) > sessionMax
}

// startSession signs the browser in, and forgets the sessions of a login
// that is no more.
func (s *Server) startSession(w http.ResponseWriter) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return
	}
	id, stamp, now := hex.EncodeToString(raw), s.gate.LoginStamp(), s.now()
	s.mu.Lock()
	var oldest string
	for old, one := range s.sessions {
		if one.stamp != stamp || s.expired(one, now) {
			delete(s.sessions, old)
		} else if oldest == "" || one.used.Before(s.sessions[oldest].used) {
			oldest = old
		}
	}
	if len(s.sessions) >= maxSessions {
		delete(s.sessions, oldest)
	}
	s.sessions[id] = &session{stamp: stamp, made: now, used: now}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) setToken(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 3600})
}

// Emit sends an event to every page that is open. A page that does not keep
// up misses events rather than holding the others back; the state it shows
// is refreshed by the next one.
func (s *Server) Emit(name string, data any) {
	message, err := json.Marshal(map[string]any{"name": name, "data": data})
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		select {
		case c <- message:
		default:
		}
	}
}

// knownHost refuses a request that reached this machine's own address
// under a name that is not its own. That is how a page of another site gets
// a browser to talk to a server on the same machine (it points its own name
// at 127.0.0.1), and from there it could try passwords. A server reached
// over the network is not checked: there the name is whatever its owner
// uses for it.
func (s *Server) knownHost(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || !local.IP.IsLoopback() {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || slices.Contains(s.Hosts, host) {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) allowed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) == 1
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The address with the token: remember it and go on without it, so that
	// it does not stay in the address bar and in the history.
	for name, value := range securityHeaders {
		w.Header().Set(name, value)
	}
	required := s.gate.LoginRequired()
	if !s.knownHost(r) {
		http.Error(w, "This is not an address of Netro. Open it by the address Netro printed, or start it with -host and the name it is reached by.", http.StatusForbidden)
		return
	}
	if token := r.URL.Query().Get("token"); token != "" && r.Method == http.MethodGet {
		if !required && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
			http.Error(w, "This address is not valid (any more). Open the one Netro printed when it was started with -web.", http.StatusForbidden)
			return
		}
		if !required {
			s.setToken(w)
		}
		// To a place of this server, whatever the address said.
		http.Redirect(w, r, path.Clean("/"+r.URL.Path), http.StatusSeeOther)
		return
	}
	// With a login the pages are free to load (they hold no secrets, and
	// must show the form); the calls are what the session is needed for.
	if !required && !s.allowed(r) {
		http.Error(w, "Open the address Netro printed when it was started with -web: it carries the access token.", http.StatusUnauthorized)
		return
	}
	// A page of another site must not act with this browser's cookie.
	if origin := r.Header.Get("Origin"); origin != "" {
		if u, err := url.Parse(origin); err != nil || u.Host != r.Host {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/wails/runtime.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(runtimeJS))
	case "/api/call":
		s.call(w, r, required)
	case "/api/events":
		if required && !s.signedIn(r) {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		s.events(w, r)
	default:
		s.assets.ServeHTTP(w, r)
	}
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

var errorType = reflect.TypeOf((*error)(nil)).Elem()

// call runs one method of the service: {"method": "Connect", "args": [...]}.
func (s *Server) call(w http.ResponseWriter, r *http.Request, required bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Method string            `json:"method"`
		Args   []json.RawMessage `json:"args"`
	}
	// Whoever is not in yet has nothing long to say.
	limit := int64(16 << 20)
	if required && !s.signedIn(r) {
		limit = 4 << 10
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(&req); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "bad request: " + err.Error()})
		return
	}
	// Signing in is this server's business here: in the app's own window
	// the service does it for the whole program, here it is per browser.
	switch req.Method {
	case "LoginState":
		reply(w, http.StatusOK, map[string]any{"result": map[string]bool{"required": required, "unlocked": !required || s.signedIn(r)}})
		return
	case "Login":
		var username, password string
		if len(req.Args) != 2 || json.Unmarshal(req.Args[0], &username) != nil || json.Unmarshal(req.Args[1], &password) != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": "Login takes a username and a password"})
			return
		}
		if err := s.gate.CheckLogin(username, password); err != nil {
			reply(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		if required {
			s.startSession(w)
		}
		reply(w, http.StatusOK, map[string]any{"result": nil})
		return
	}
	if required && !s.signedIn(r) {
		reply(w, http.StatusUnauthorized, map[string]string{"error": "sign in first"})
		return
	}
	result, err := s.invoke(req.Method, req.Args)
	if err != nil {
		reply(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	if req.Method == "SetLogin" {
		// What was let in under the old login is shown the door: the pages
		// that are still welcome come back by themselves.
		s.mu.Lock()
		for c := range s.clients {
			close(c)
			delete(s.clients, c)
		}
		s.mu.Unlock()
		// Whoever changed the login stays in, whichever way it is now.
		if s.gate.LoginRequired() {
			s.startSession(w)
		} else {
			s.setToken(w)
		}
	}
	reply(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) invoke(name string, args []json.RawMessage) (any, error) {
	// The methods the window may call, and no others: those of the service's
	// life cycle are the application's own.
	method := s.target.MethodByName(name)
	if !method.IsValid() || strings.HasPrefix(name, "Service") {
		return nil, fmt.Errorf("unknown method %q", name)
	}
	t := method.Type()
	if len(args) != t.NumIn() {
		return nil, fmt.Errorf("%s takes %d arguments, got %d", name, t.NumIn(), len(args))
	}
	in := make([]reflect.Value, len(args))
	for i, raw := range args {
		v := reflect.New(t.In(i))
		if err := json.Unmarshal(raw, v.Interface()); err != nil {
			return nil, fmt.Errorf("%s: argument %d: %w", name, i+1, err)
		}
		in[i] = v.Elem()
	}
	var result any
	for _, out := range method.Call(in) {
		if out.Type().Implements(errorType) {
			if !out.IsNil() {
				return nil, out.Interface().(error)
			}
			continue
		}
		result = out.Interface()
	}
	return result, nil
}

// events streams what Emit sends, as server-sent events.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	c := make(chan []byte, 64)
	s.mu.Lock()
	s.clients[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case message, ok := <-c:
			if !ok {
				return // shown the door (see call)
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", message); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// runtimeJS stands in for the Wails runtime (see the package comment).
const runtimeJS = `// Netro in a browser: the stand-in for the Wails runtime (internal/webui).
export const Call = {
  async ByName(name, ...args) {
    let response
    try {
      response = await fetch('/api/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: name.split('.').pop(), args }),
      })
    } catch {
      throw new Error('Netro is not running any more')
    }
    if (response.status === 401) {
      // Not signed in (any more): loading the page again asks for the login,
      // or says which address to open.
      location.reload()
      throw new Error('Not signed in')
    }
    const body = await response.json()
    if (!response.ok) throw new Error(body.error)
    return body.result
  },
}

const handlers = {}
export const Events = {
  On(name, fn) {
    ;(handlers[name] ??= []).push(fn)
    listen()
  },
}

// The stream is opened when the first handler asks for events, which is
// after signing in: opened before, it would be refused, and a refused stream
// is not tried again. Once open, the browser reconnects by itself when it
// breaks; if it is refused then (Netro was restarted, the login changed),
// the next call finds out and the page starts over.
let stream = null
function listen() {
  if (stream) return
  stream = new EventSource('/api/events')
  stream.onmessage = (e) => {
    const message = JSON.parse(e.data)
    for (const fn of handlers[message.name] ?? []) fn({ data: message.data })
  }
  stream.onerror = () => {
    if (stream.readyState !== EventSource.CLOSED) return // reconnecting
    stream = null
    setTimeout(() => Call.ByName('LoginState').then((s) => (s.unlocked ? listen() : location.reload()), () => setTimeout(listen, 3000)), 1000)
  }
}
`
