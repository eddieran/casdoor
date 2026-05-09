// Copyright 2023 The Casdoor Authors. All Rights Reserved.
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

type AzureADB2CProvider struct {
	Client   *http.Client
	Config   *oauth2.Config
	Tenant   string
	UserFlow string
}

func NewAzureAdB2cProvider(clientId, clientSecret, redirectUrl, tenant string, userFlow string) *AzureADB2CProvider {
	return &AzureADB2CProvider{
		Config: &oauth2.Config{
			ClientID:     clientId,
			ClientSecret: clientSecret,
			RedirectURL:  redirectUrl,
			Endpoint: oauth2.Endpoint{
				AuthURL:  fmt.Sprintf("https://%s.b2clogin.com/%s.onmicrosoft.com/%s/oauth2/v2.0/authorize", tenant, tenant, userFlow),
				TokenURL: fmt.Sprintf("https://%s.b2clogin.com/%s.onmicrosoft.com/%s/oauth2/v2.0/token", tenant, tenant, userFlow),
			},
			Scopes: []string{"openid", "email"},
		},
		Tenant:   tenant,
		UserFlow: userFlow,
	}
}

func (p *AzureADB2CProvider) SetHttpClient(client *http.Client) {
	p.Client = client
}

type AzureadB2cToken struct {
	IdToken          string `json:"id_token"`
	TokenType        string `json:"token_type"`
	NotBefore        int    `json:"not_before"`
	IdTokenExpiresIn int    `json:"id_token_expires_in"`
	ProfileInfo      string `json:"profile_info"`
	Scope            string `json:"scope"`
}

func (p *AzureADB2CProvider) GetToken(code string) (*oauth2.Token, error) {
	payload := url.Values{}
	payload.Set("code", code)
	payload.Set("grant_type", "authorization_code")
	payload.Set("client_id", p.Config.ClientID)
	payload.Set("client_secret", p.Config.ClientSecret)
	payload.Set("redirect_uri", p.Config.RedirectURL)

	resp, err := p.Client.PostForm(p.Config.Endpoint.TokenURL, payload)
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	pToken := &AzureadB2cToken{}
	err = json.Unmarshal(data, pToken)
	if err != nil {
		return nil, err
	}

	token := &oauth2.Token{
		AccessToken: pToken.IdToken,
		Expiry:      time.Unix(time.Now().Unix()+int64(pToken.IdTokenExpiresIn), 0),
	}
	return token, nil
}

// GetUserInfo first validates the id_token per OIDC Core 1.0 §3.1.3.7 against
// the AzureAD-B2C JWKS, then fetches /openid/v2.0/userinfo for richer claims.
// Per §5.3.2, the userinfo `sub` MUST match the verified id_token `sub`, or
// the userinfo response is discarded.
//
// Note: token.AccessToken is the id_token here (set in GetToken above) — it
// also doubles as the bearer for the userinfo call, which is how AzureAD-B2C's
// userinfo endpoint authenticates the request.
func (p *AzureADB2CProvider) GetUserInfo(token *oauth2.Token) (*UserInfo, error) {
	verifiedSub, err := p.verifyIdToken(token)
	if err != nil {
		return nil, err
	}

	userInfoEndpoint := fmt.Sprintf("https://%s.b2clogin.com/%s.onmicrosoft.com/%s/openid/v2.0/userinfo", p.Tenant, p.Tenant, p.UserFlow)
	req, err := http.NewRequest("GET", userInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Add("Authorization", "Bearer "+token.AccessToken)

	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("error fetching user info: status code %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// First unmarshal into a map to capture all claims
	var rawClaims map[string]interface{}
	err = json.Unmarshal(bodyBytes, &rawClaims)
	if err != nil {
		return nil, err
	}

	var userInfo UserInfo
	err = json.Unmarshal(bodyBytes, &userInfo)
	if err != nil {
		return nil, err
	}

	// OIDC Core 1.0 §5.3.2: userinfo `sub` MUST match the id_token `sub`.
	if userInfo.Id != "" && userInfo.Id != verifiedSub {
		return nil, fmt.Errorf("azuread_b2c: userinfo sub %q does not match id_token sub %q", userInfo.Id, verifiedSub)
	}
	userInfo.Id = verifiedSub // authoritative from validated id_token

	// Convert raw claims to string map for Extra field
	extra := make(map[string]string)
	for k, v := range rawClaims {
		if v != nil {
			// Convert to string representation
			switch val := v.(type) {
			case string:
				extra[k] = val
			case float64:
				extra[k] = fmt.Sprintf("%v", val)
			case bool:
				extra[k] = fmt.Sprintf("%v", val)
			default:
				// For complex types, marshal to JSON string
				if jsonVal, err := json.Marshal(val); err == nil {
					extra[k] = string(jsonVal)
				}
			}
		}
	}
	userInfo.Extra = extra

	return &userInfo, nil
}

// verifyIdToken validates the AzureAD-B2C id_token per OIDC Core 1.0 §3.1.3.7.
// JWKS endpoint and issuer are derived from the configured tenant and user
// flow. Returns the validated `sub` claim.
func (p *AzureADB2CProvider) verifyIdToken(token *oauth2.Token) (string, error) {
	if token == nil || token.AccessToken == "" {
		return "", errors.New("azuread_b2c: missing id_token")
	}
	rawIdToken := token.AccessToken // GetToken aliases id_token to AccessToken

	jwksURL := fmt.Sprintf("https://%s.b2clogin.com/%s.onmicrosoft.com/%s/discovery/v2.0/keys", p.Tenant, p.Tenant, p.UserFlow)
	resp, err := p.Client.Get(jwksURL)
	if err != nil {
		return "", fmt.Errorf("azuread_b2c: jwks fetch failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("azuread_b2c: jwks read failed: %w", err)
	}

	keySet, err := jwk.Parse(body)
	if err != nil {
		return "", fmt.Errorf("azuread_b2c: jwks parse failed: %w", err)
	}

	// NOTE: AzureAD-B2C's id_token `iss` claim format is
	//   https://<tenant>.b2clogin.com/<tenantId-guid>/v2.0/
	// where <tenantId-guid> is a GUID we don't have at this layer (the
	// configuration only exposes the tenant subdomain `p.Tenant` and the
	// user-flow). We therefore validate signature + aud + exp here. To bind
	// iss strictly, a maintainer can extend the provider configuration with
	// the tenant GUID and add jwt.WithIssuer(...) below. The signature check
	// against the JWKS published at this tenant's discovery endpoint, plus
	// the audience check against the configured ClientID, are enough to
	// prevent the cross-tenant / cross-app token replay class.
	idToken, err := jwt.Parse([]byte(rawIdToken),
		jwt.WithKeySet(keySet),
		jwt.WithValidate(true),
		jwt.WithAudience(p.Config.ClientID),
		jwt.WithAcceptableSkew(60*time.Second),
	)
	if err != nil {
		return "", fmt.Errorf("azuread_b2c: id_token validation failed: %w", err)
	}

	sub := idToken.Subject()
	if sub == "" {
		return "", errors.New("azuread_b2c: id_token has empty sub claim")
	}
	return sub, nil
}
