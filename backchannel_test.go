package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// logoutIssuer serves discovery and keys, and signs logout tokens like a provider
type logoutIssuer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newLogoutIssuer(t *testing.T) *logoutIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &logoutIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *logoutIssuer) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("logout+jwt").WithHeader("kid", "k"))
	if err != nil {
		t.Fatal(err)
	}
	c := map[string]any{
		"iss": f.URL, "aud": "up2date", "iat": time.Now().Unix(), "exp": time.Now().Add(2 * time.Minute).Unix(), "jti": "j",
		"events": map[string]any{backchannelEvent: map[string]any{}},
	}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	tok, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestBackchannelLogout(t *testing.T) {
	f := newLogoutIssuer(t)
	dir := t.TempDir()
	newAuth := func() *Authenticator {
		return &Authenticator{cfg: &Config{Issuer: f.URL, ClientID: "up2date", SessionSecret: "s", StateDir: dir}}
	}
	a := newAuth()
	// The route must pass the cross-origin protection, which a provider's server-side post does
	handler := http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.HandleBackchannelLogout(w, r) }))
	post := func(token string) int {
		r := httptest.NewRequest("POST", "/auth/backchannel-logout", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	session := func(sub, sid string) *http.Request {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		v, err := sign("s", sessionData{Sub: sub, SID: sid, Expires: time.Now().Add(time.Hour).Unix(), Issued: time.Now().UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: v})
		return r
	}
	alive := func(r *http.Request) bool { _, ok := a.Session(r); return ok }

	one, other := session("u1", "s1"), session("u1", "s2")
	for name, claims := range map[string]map[string]any{
		"ID token":     {"sub": "u1", "sid": "s1", "events": nil, "nonce": "n"},
		"with nonce":   {"sub": "u1", "sid": "s1", "nonce": "n"},
		"other client": {"sub": "u1", "sid": "s1", "aud": "another-client"},
		"other issuer": {"sub": "u1", "sid": "s1", "iss": "https://evil.example.com"},
		"expired":      {"sub": "u1", "sid": "s1", "exp": time.Now().Add(-time.Minute).Unix()},
		"names no one": {},
	} {
		if code := post(f.token(t, claims)); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if !alive(one) || !alive(other) {
		t.Fatal("a rejected token ended a session")
	}

	if code := post(f.token(t, map[string]any{"sub": "u1", "sid": "s1"})); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	if alive(one) || !alive(other) {
		t.Fatal("sid logout must end exactly its session")
	}
	a = newAuth()
	if alive(one) || !alive(other) {
		t.Fatal("ended sessions not kept across a restart")
	}

	if code := post(f.token(t, map[string]any{"sub": "u1"})); code != http.StatusOK {
		t.Fatalf("subject logout: %d", code)
	}
	if alive(other) || !alive(session("u1", "s3")) {
		t.Fatal("subject logout must end earlier sessions only")
	}

	if err := os.WriteFile(filepath.Join(dir, endedSessionsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a = newAuth()
	if alive(session("u2", "s9")) {
		t.Fatal("an unreadable ended-sessions file must end every session")
	}
}
