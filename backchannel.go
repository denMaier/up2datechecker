package main

// OpenID Connect Back-Channel Logout 1.0: when someone signs out at the provider or in
// another app, the provider posts a signed logout token here, and the session cookies of
// that provider session stop working at once instead of lasting until they expire.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	endedSessionsFile = "ended-sessions.json"
	backchannelEvent  = "http://schemas.openid.net/event/backchannel-logout"
)

// endedSessions remembers provider sessions that have ended. Session cookies are stateless,
// so an ended session is kept until every cookie issued in it has expired.
type endedSessions struct {
	mu     sync.Mutex
	path   string
	loaded bool
	err    error // a file that cannot be read ends every session, so a lost logout cannot be undone by a broken file
	data   endedData
}

type endedData struct {
	SIDs     map[string]int64 `json:"sids"`     // provider session ID → when it ended, in Unix milliseconds
	Subjects map[string]int64 `json:"subjects"` // subject → when all of the subject's sessions ended
}

func (e *endedSessions) load() {
	if e.loaded {
		return
	}
	e.loaded = true
	e.data = endedData{SIDs: map[string]int64{}, Subjects: map[string]int64{}}
	b, err := os.ReadFile(e.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &e.data)
	}
	if err != nil {
		e.err = fmt.Errorf("reading %s: %w", e.path, err)
		log.Printf("every session counts as ended until this is fixed: %v", e.err)
		return
	}
	if e.data.SIDs == nil {
		e.data.SIDs = map[string]int64{}
	}
	if e.data.Subjects == nil {
		e.data.Subjects = map[string]int64{}
	}
}

// ended reports whether a session issued at issued (Unix milliseconds) has been ended by the provider
func (e *endedSessions) ended(sid, sub string, issued int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.load()
	if e.err != nil {
		return true
	}
	if _, ok := e.data.SIDs[sid]; ok && sid != "" {
		return true
	}
	at, ok := e.data.Subjects[sub]
	return ok && issued <= at
}

// end records a logout: of one provider session when sid is set, else of every session of sub
func (e *endedSessions) end(sid, sub string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.load()
	if e.err != nil {
		return e.err
	}
	now := time.Now()
	if sid != "" {
		e.data.SIDs[sid] = now.UnixMilli()
	} else {
		e.data.Subjects[sub] = now.UnixMilli()
	}
	// Past the session lifetime no cookie of an ended session is left
	oldest := now.Add(-sessionTTL).UnixMilli()
	for _, m := range []map[string]int64{e.data.SIDs, e.data.Subjects} {
		for k, at := range m {
			if at < oldest {
				delete(m, k)
			}
		}
	}
	b, err := json.Marshal(e.data)
	if err != nil {
		return err
	}
	tmp := e.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.path)
}

func (a *Authenticator) endedSessions() *endedSessions {
	a.endedOnce.Do(func() {
		a.ended = &endedSessions{path: filepath.Join(a.cfg.StateDir, endedSessionsFile)}
	})
	return a.ended
}

// HandleBackchannelLogout receives the provider's logout token. It carries no cookie and no
// CSRF header: the token's signature, issuer and audience are what make the request genuine.
func (a *Authenticator) HandleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": msg})
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	raw := r.PostFormValue("logout_token")
	if raw == "" {
		fail(http.StatusBadRequest, "missing logout_token")
		return
	}
	p, err := a.getProvider()
	if err != nil {
		fail(http.StatusServiceUnavailable, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	tok, err := p.Verifier(&oidc.Config{ClientID: a.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		fail(http.StatusBadRequest, "logout token rejected: "+err.Error())
		return
	}
	var c struct {
		SID    string                     `json:"sid"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := tok.Claims(&c); err != nil {
		fail(http.StatusBadRequest, "unreadable logout token claims")
		return
	}
	// An ID token is signed by the same key; the event and the missing nonce tell them apart
	if _, ok := c.Events[backchannelEvent]; !ok || tok.Nonce != "" {
		fail(http.StatusBadRequest, "not a logout token")
		return
	}
	if c.SID == "" && tok.Subject == "" {
		fail(http.StatusBadRequest, "the logout token names neither a session nor a subject")
		return
	}
	if err := a.endedSessions().end(c.SID, tok.Subject); err != nil {
		log.Printf("could not record a back-channel logout: %v", err)
		fail(http.StatusInternalServerError, "could not record the logout")
		return
	}
	w.WriteHeader(http.StatusOK)
}
