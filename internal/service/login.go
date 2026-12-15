package service

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// The login of the interface (Settings → Security). It guards the door and
// nothing more: the configuration on disk is not encrypted with it. Of the
// password only a salted hash is kept.
//
// In a web browser (netro -web) it is enforced by the server, which refuses
// every call without a session (internal/webui). In the app's own window the
// interface asks before it shows anything; the calls themselves come from
// the program's own window there.

const loginRounds = 210_000

func hashPassword(password, saltHex string) (string, error) {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, loginRounds, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}

// LoginState tells the interface whether it has to ask before showing itself.
type LoginState struct {
	Required bool `json:"required"`
	Unlocked bool `json:"unlocked"`
}

// loginRequired reports whether a username and a password are asked for.
func (s *Service) loginRequired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Login.Enabled
}

// loginStamp changes whenever the login does: what was signed in with the
// old one is not signed in any more.
func (s *Service) loginStamp() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Login.Username + ":" + s.cfg.Login.Hash
}

var (
	errLogin     = errors.New("wrong username or password")
	errLoginBusy = errors.New("too many attempts to sign in: try again in a moment")
)

// loginQueue is how many wrong attempts may be waiting for their answer.
const loginQueue = 16

// Gate is the login as the web interface's server needs it. It is not a
// set of methods of the Service, which the interface could then call.
type Gate struct{ s *Service }

// LoginGate returns the login of s.
func LoginGate(s *Service) Gate { return Gate{s} }

// LoginRequired reports whether a username and a password are asked for.
func (g Gate) LoginRequired() bool { return g.s.loginRequired() }

// LoginStamp changes whenever the login does.
func (g Gate) LoginStamp() string { return g.s.loginStamp() }

// CheckLogin compares a username and a password with the stored login.
func (g Gate) CheckLogin(username, password string) error {
	return g.s.checkLogin(username, password)
}

// checkLogin compares a username and a password with the stored login.
// A right one is answered at once. A wrong one is answered a second after
// the wrong one before it, and only so many may be waiting: beyond that
// attempts are turned away unexamined, so that guessing gets one answer a
// second however many guesses are sent, and cannot pile up without end.
func (s *Service) checkLogin(username, password string) error {
	s.mu.Lock()
	login := s.cfg.Login
	s.mu.Unlock()
	if !login.Enabled {
		return nil
	}
	if s.loginWaiting.Add(1) > loginQueue {
		s.loginWaiting.Add(-1)
		return errLoginBusy
	}
	defer s.loginWaiting.Add(-1)
	hash, err := hashPassword(password, login.Salt)
	if err != nil {
		return err
	}
	okUser := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(login.Username))
	okPass := subtle.ConstantTimeCompare([]byte(hash), []byte(login.Hash))
	if okUser&okPass != 1 {
		s.loginMu.Lock()
		time.Sleep(time.Second)
		s.loginMu.Unlock()
		return errLogin
	}
	return nil
}

// LoginState is asked by the app's own window when it opens. Signing in
// holds for as long as the program runs.
func (s *Service) LoginState() LoginState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return LoginState{Required: s.cfg.Login.Enabled, Unlocked: !s.cfg.Login.Enabled || s.unlocked}
}

// Login signs the app's own window in.
func (s *Service) Login(username, password string) error {
	if err := s.checkLogin(username, password); err != nil {
		return err
	}
	s.mu.Lock()
	s.unlocked = true
	s.mu.Unlock()
	return nil
}

var errLoginCurrent = errors.New("the current password is wrong")

// SetLogin switches the login on or off and sets what to sign in with. An
// empty password keeps the one there is. While there is a login, current is
// its password: being signed in is not enough to change it, so that a
// session left open (or a stolen one) cannot lock its owner out.
func (s *Service) SetLogin(enabled bool, username, password, current string) error {
	username = strings.TrimSpace(username)
	s.mu.Lock()
	was := s.cfg.Login
	s.mu.Unlock()
	if was.Enabled {
		if err := s.checkLogin(was.Username, current); err != nil {
			if errors.Is(err, errLogin) {
				return errLoginCurrent
			}
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.Login != was {
		return errors.New("the login was changed meanwhile: try again")
	}
	login := s.cfg.Login
	if !enabled && s.cfg.Settings.AllowWAN {
		return errors.New("the proxy accepts connections from the internet, which needs the login: switch that off first")
	}
	login.Enabled = enabled
	if enabled {
		if username == "" {
			return errors.New("a username is required")
		}
		login.Username = username
		if password == "" && login.Hash == "" {
			return errors.New("a password is required")
		}
	}
	if enabled && password != "" {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		login.Salt = hex.EncodeToString(salt)
		hash, err := hashPassword(password, login.Salt)
		if err != nil {
			return err
		}
		login.Hash = hash
	}
	previous := s.cfg.Login
	s.cfg.Login = login
	if err := s.save(); err != nil {
		s.cfg.Login = previous
		return err
	}
	s.unlocked = true // whoever set it is in
	return nil
}
