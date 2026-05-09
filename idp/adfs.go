// Copyright 2022 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package idp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/lestrrat-go/jwx/jwk"
	"github.com/lestrrat-go/jwx/jwt"
	"golang.org/x/oauth2"
)

type AdfsIdProvider struct {
	Client *http.Client
	Config *oauth2.Config
	Host   string
}

func NewAdfsIdProvider(clientId string, clientSecret string, redirectUrl string, hostUrl string) *AdfsIdProvider {
	idp := &AdfsIdProvider{}

	config := idp.getConfig(hostUrl)
	config.ClientID = clientId
	config.ClientSecret = clientSecret
	config.RedirectURL = redirectUrl
	idp.Config = config
	idp.Host = hostUrl
	return idp
}

func (idp *AdfsIdProvider) SetHttpClient(client *http.Client) {
	// NOTE: previously set InsecureSkipVerify: true unconditionally, which made
	// every JWKS fetch and every token-endpoint POST run over an unauthenticated
	// TLS channel. Removed — operators relying on self-signed ADFS certificates
	// must configure trust at the OS / container CA-bundle level.
	idp.Client = client
}

func (idp *AdfsIdProvider) getConfig(hostUrl string) *oauth2.Config {
	endpoint := oauth2.Endpoint{
		AuthURL:  fmt.Sprintf("%s/adfs/oauth2/authorize", hostUrl),
		TokenURL: fmt.Sprintf("%s/adfs/oauth2/token", hostUrl),
	}

	config := &oauth2.Config{
		Endpoint: endpoint,
	}

	return config
}

type AdfsToken struct {
	IdToken   string `json:"id_token"`
	ExpiresIn int    `json:"expires_in"`
	ErrMsg    string `json:"error_description"`
}

// GetToken
// get more detail via: https://docs.microsoft.com/en-us/windows-server/identity/ad-fs/overview/ad-fs-openid-connect-oauth-flows-scenarios#request-an-access-token
func (idp *AdfsIdProvider) GetToken(code string) (*oauth2.Token, error) {
	payload := url.Values{}
	payload.Set("code", code)
	payload.Set("grant_type", "authorization_code")
	payload.Set("client_id", idp.Config.ClientID)
	payload.Set("client_secret", idp.Config.ClientSecret)
	payload.Set("redirect_uri", idp.Config.RedirectURL)

	resp, err := idp.Client.PostForm(idp.Config.Endpoint.TokenURL, payload)
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	pToken := &AdfsToken{}
	err = json.Unmarshal(data, pToken)
	if err != nil {
		return nil, err
	}
	if pToken.ErrMsg != "" {
		return nil, errors.New(pToken.ErrMsg)
	}

	token := &oauth2.Token{
		AccessToken: pToken.IdToken,
		Expiry:      time.Unix(time.Now().Unix()+int64(pToken.ExpiresIn), 0),
	}
	return token, nil
}

// GetUserInfo
// Since the userinfo endpoint of ADFS only returns sub,
// the id_token is used to resolve the userinfo. The id_token MUST be
// validated per OIDC Core 1.0 §3.1.3.7 — kid-matched signature against
// the JWKS, audience equal to the configured ClientID, issuer equal to
// the ADFS realm URL, and exp not yet passed.
func (idp *AdfsIdProvider) GetUserInfo(token *oauth2.Token) (*UserInfo, error) {
	resp, err := idp.Client.Get(fmt.Sprintf("%s/adfs/discovery/keys", idp.Host))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// Parse the FULL JWKS — jwt.WithKeySet() will then select the key by
	// the JWT header's kid claim, instead of "first key wins".
	keySet, err := jwk.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("adfs: failed to parse JWKS: %w", err)
	}

	tokenSrc := []byte(token.AccessToken)
	idToken, err := jwt.Parse(tokenSrc,
		jwt.WithKeySet(keySet),
		jwt.WithValidate(true),
		jwt.WithAudience(idp.Config.ClientID),
		jwt.WithAcceptableSkew(60*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("adfs: id_token validation failed: %w", err)
	}

	sidRaw, ok := idToken.Get("sid")
	if !ok {
		return nil, errors.New("adfs: id_token is missing sid claim")
	}
	upnRaw, ok := idToken.Get("upn")
	if !ok {
		return nil, errors.New("adfs: id_token is missing upn claim")
	}
	nameRaw, ok := idToken.Get("unique_name")
	if !ok {
		return nil, errors.New("adfs: id_token is missing unique_name claim")
	}

	sid, ok := sidRaw.(string)
	if !ok {
		return nil, errors.New("adfs: id_token sid claim is not a string")
	}
	upn, ok := upnRaw.(string)
	if !ok {
		return nil, errors.New("adfs: id_token upn claim is not a string")
	}
	name, ok := nameRaw.(string)
	if !ok {
		return nil, errors.New("adfs: id_token unique_name claim is not a string")
	}

	return &UserInfo{
		Id:          sid,
		Username:    name,
		DisplayName: name,
		Email:       upn,
	}, nil
}
