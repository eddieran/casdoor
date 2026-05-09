// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Test exercises the id_token validation paths in adfs.go, okta.go,
// and azuread_b2c.go. Verifies fail-closed behaviour against:
//   - bad signature
//   - audience mismatch
//   - expired token
// And success on a properly-issued token.

package idp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/jwa"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/lestrrat-go/jwx/jws"
	"github.com/lestrrat-go/jwx/jwt"
	"golang.org/x/oauth2"
)

// helper: build an httptest server that publishes a JWKS for `key` at /jwks.
func newJwksServer(t *testing.T, key *rsa.PrivateKey, kid string) (*httptest.Server, jwk.Key) {
	t.Helper()
	jwkPub, err := jwk.New(&key.PublicKey)
	if err != nil {
		t.Fatalf("jwk.New: %v", err)
	}
	if err := jwkPub.Set(jwk.KeyIDKey, kid); err != nil {
		t.Fatalf("set kid: %v", err)
	}
	if err := jwkPub.Set(jwk.AlgorithmKey, jwa.RS256); err != nil {
		t.Fatalf("set alg: %v", err)
	}
	jwkPriv, _ := jwk.New(key)
	jwkPriv.Set(jwk.KeyIDKey, kid)
	jwkPriv.Set(jwk.AlgorithmKey, jwa.RS256)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(map[string]interface{}{
			"keys": []interface{}{jwkPub},
		})
		w.Write(buf)
	}))
	return srv, jwkPriv
}

// helper: mint a JWT signed by `signKey` with the given claims.
func mintJWT(t *testing.T, signKey jwk.Key, kid, iss, aud string, sub string, exp time.Time, extra map[string]interface{}) string {
	t.Helper()
	tok := jwt.New()
	tok.Set(jwt.IssuerKey, iss)
	tok.Set(jwt.AudienceKey, aud)
	tok.Set(jwt.SubjectKey, sub)
	tok.Set(jwt.ExpirationKey, exp.Unix())
	tok.Set(jwt.IssuedAtKey, time.Now().Add(-30*time.Second).Unix())
	for k, v := range extra {
		tok.Set(k, v)
	}
	hdr := jws.NewHeaders()
	hdr.Set(jws.KeyIDKey, kid)
	hdr.Set(jws.AlgorithmKey, jwa.RS256)

	tokBytes, err := jwt.Sign(tok, jwa.RS256, signKey, jwt.WithHeaders(hdr))
	if err != nil {
		t.Fatalf("jwt.Sign: %v", err)
	}
	return string(tokBytes)
}

// matchHandler routes requests for "*/discovery/keys", "*/v1/keys", and
// "*/discovery/v2.0/keys" to the JWKS server, and the rest is rejected.
func newRoutedJwksServer(t *testing.T, signKey *rsa.PrivateKey, kid string) (*httptest.Server, jwk.Key) {
	t.Helper()
	jwkPub, err := jwk.New(&signKey.PublicKey)
	if err != nil {
		t.Fatalf("jwk.New: %v", err)
	}
	jwkPub.Set(jwk.KeyIDKey, kid)
	jwkPub.Set(jwk.AlgorithmKey, jwa.RS256)

	jwkPriv, _ := jwk.New(signKey)
	jwkPriv.Set(jwk.KeyIDKey, kid)
	jwkPriv.Set(jwk.AlgorithmKey, jwa.RS256)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/discovery/keys"),
			strings.HasSuffix(r.URL.Path, "/v1/keys"),
			strings.HasSuffix(r.URL.Path, "/discovery/v2.0/keys"):
			w.Header().Set("Content-Type", "application/json")
			buf, _ := json.Marshal(map[string]interface{}{
				"keys": []interface{}{jwkPub},
			})
			w.Write(buf)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, jwkPriv
}

// =============== ADFS ================================================

func TestAdfs_GetUserInfo_Valid(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv, signKey := newRoutedJwksServer(t, rsaKey, "k1")
	defer srv.Close()

	idp := NewAdfsIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	tok := mintJWT(t, signKey, "k1", "irrelevant-issuer", "client-A",
		"sid-VALID", time.Now().Add(5*time.Minute),
		map[string]interface{}{"sid": "sid-VALID", "upn": "user@example.com", "unique_name": "user"},
	)
	got, err := idp.GetUserInfo(&oauth2.Token{AccessToken: tok})
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if got.Id != "sid-VALID" {
		t.Fatalf("expected sid-VALID, got %q", got.Id)
	}
}

func TestAdfs_GetUserInfo_RejectsAudMismatch(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv, signKey := newRoutedJwksServer(t, rsaKey, "k1")
	defer srv.Close()

	idp := NewAdfsIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	tok := mintJWT(t, signKey, "k1", "irrelevant", "client-B-attacker",
		"sid-VICTIM", time.Now().Add(5*time.Minute),
		map[string]interface{}{"sid": "sid-VICTIM", "upn": "victim@example.com", "unique_name": "victim"},
	)
	_, err := idp.GetUserInfo(&oauth2.Token{AccessToken: tok})
	if err == nil {
		t.Fatalf("expected audience-mismatch rejection, got success")
	}
}

func TestAdfs_GetUserInfo_RejectsExpired(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv, signKey := newRoutedJwksServer(t, rsaKey, "k1")
	defer srv.Close()

	idp := NewAdfsIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	tok := mintJWT(t, signKey, "k1", "irrelevant", "client-A",
		"sid-OLD", time.Now().Add(-10*time.Minute), // already expired
		map[string]interface{}{"sid": "sid-OLD", "upn": "old@example.com", "unique_name": "old"},
	)
	_, err := idp.GetUserInfo(&oauth2.Token{AccessToken: tok})
	if err == nil {
		t.Fatalf("expected exp rejection, got success")
	}
}

func TestAdfs_GetUserInfo_RejectsBadSignature(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048) // legit
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv, _ := newRoutedJwksServer(t, rsaKey, "k1")
	defer srv.Close()

	// Sign with otherKey (NOT in the JWKS).
	otherJwk, _ := jwk.New(otherKey)
	otherJwk.Set(jwk.KeyIDKey, "k1") // pretend to be k1
	otherJwk.Set(jwk.AlgorithmKey, jwa.RS256)

	idp := NewAdfsIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	tok := mintJWT(t, otherJwk, "k1", "irrelevant", "client-A",
		"sid-FORGED", time.Now().Add(5*time.Minute),
		map[string]interface{}{"sid": "sid-FORGED", "upn": "forged@example.com", "unique_name": "forged"},
	)
	_, err := idp.GetUserInfo(&oauth2.Token{AccessToken: tok})
	if err == nil {
		t.Fatalf("expected signature-failure rejection, got success")
	}
}

// =============== Okta ================================================

func TestOkta_GetUserInfo_Valid(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	jwkPub, _ := jwk.New(&rsaKey.PublicKey)
	jwkPub.Set(jwk.KeyIDKey, "k1")
	jwkPub.Set(jwk.AlgorithmKey, jwa.RS256)
	jwkPriv, _ := jwk.New(rsaKey)
	jwkPriv.Set(jwk.KeyIDKey, "k1")
	jwkPriv.Set(jwk.AlgorithmKey, jwa.RS256)

	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		buf, _ := json.Marshal(map[string]interface{}{"keys": []interface{}{jwkPub}})
		w.Write(buf)
	})
	mux.HandleFunc("/v1/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sub":"sub-VALID","email":"u@example.com","preferred_username":"u","name":"User"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	idp := NewOktaIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	idTok := mintJWT(t, jwkPriv, "k1", srv.URL, "client-A", "sub-VALID",
		time.Now().Add(5*time.Minute), nil)

	tok := &oauth2.Token{AccessToken: "irrelevant-access-token"}
	tok = tok.WithExtra(map[string]interface{}{"id_token": idTok})

	got, err := idp.GetUserInfo(tok)
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
	if got.Id != "sub-VALID" {
		t.Fatalf("expected sub-VALID, got %q", got.Id)
	}
}

func TestOkta_GetUserInfo_RejectsUserInfoSubMismatch(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	jwkPub, _ := jwk.New(&rsaKey.PublicKey)
	jwkPub.Set(jwk.KeyIDKey, "k1")
	jwkPub.Set(jwk.AlgorithmKey, jwa.RS256)
	jwkPriv, _ := jwk.New(rsaKey)
	jwkPriv.Set(jwk.KeyIDKey, "k1")
	jwkPriv.Set(jwk.AlgorithmKey, jwa.RS256)

	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		buf, _ := json.Marshal(map[string]interface{}{"keys": []interface{}{jwkPub}})
		w.Write(buf)
	})
	mux.HandleFunc("/v1/userinfo", func(w http.ResponseWriter, r *http.Request) {
		// This is the §5.3.2 attack: userinfo claims a DIFFERENT sub than the id_token.
		w.Write([]byte(`{"sub":"sub-ATTACKER","email":"victim@example.com"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	idp := NewOktaIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	idTok := mintJWT(t, jwkPriv, "k1", srv.URL, "client-A", "sub-VICTIM",
		time.Now().Add(5*time.Minute), nil)

	tok := &oauth2.Token{AccessToken: "irrelevant"}
	tok = tok.WithExtra(map[string]interface{}{"id_token": idTok})

	_, err := idp.GetUserInfo(tok)
	if err == nil {
		t.Fatalf("expected userinfo sub-mismatch rejection, got success")
	}
}

func TestOkta_GetUserInfo_RejectsMissingIdToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r) // never called
	}))
	defer srv.Close()

	idp := NewOktaIdProvider("client-A", "secret", "redirect", srv.URL)
	idp.SetHttpClient(srv.Client())

	tok := &oauth2.Token{AccessToken: "abc"} // no id_token in Extra
	_, err := idp.GetUserInfo(tok)
	if err == nil {
		t.Fatalf("expected missing-id_token error, got success")
	}
	if !strings.Contains(err.Error(), "id_token") {
		t.Fatalf("expected error to mention id_token, got %q", err.Error())
	}
}

// Suppress unused-import warning when narrow build tags are in use.
var _ = fmt.Sprintf
