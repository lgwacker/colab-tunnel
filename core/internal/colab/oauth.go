package colab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	DefaultColabDomain = "https://colab.research.google.com"
	DefaultTokenURI    = "https://oauth2.googleapis.com/token"
	DefaultAuthURI     = "https://accounts.google.com/o/oauth2/auth"
	RemoteRedirectURI  = "https://sdk.cloud.google.com/applicationdefaultauthcode.html"
	ClientAgentValue   = "colab-cli"
	XSSIPrefix         = ")]}'\n"
)

// publicScopes mirrors PUBLIC_SCOPES in the reference colab-cli auth module.
var publicScopes = []string{
	"openid",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/colaboratory",
	"https://www.googleapis.com/auth/drive.file",
}

// TokenResponse is the JSON payload returned by Google's OAuth2 token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// BuildOAuthURL builds the Google OAuth2 authorization URL for the remote
// copy-paste flow used by colab-cli.
func BuildOAuthURL(clientID string) string {
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("redirect_uri", RemoteRedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(publicScopes, " "))
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	q.Set("token_usage", "remote")
	return DefaultAuthURI + "?" + q.Encode()
}

// RefreshAccessToken exchanges a refresh token for a fresh access token.
func RefreshAccessToken(ctx context.Context, httpClient *http.Client, tokenURI, clientID, clientSecret, refreshToken string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("refresh_token", refreshToken)
	return postTokenForm(ctx, httpClient, tokenURI, form)
}

// ExchangeAuthCode exchanges an authorization code for access and refresh
// tokens using the remote redirect URI.
func ExchangeAuthCode(ctx context.Context, httpClient *http.Client, tokenURI, clientID, clientSecret, code string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", RemoteRedirectURI)
	return postTokenForm(ctx, httpClient, tokenURI, form)
}

func postTokenForm(ctx context.Context, httpClient *http.Client, tokenURI string, form url.Values) (*TokenResponse, error) {
	if tokenURI == "" {
		tokenURI = DefaultTokenURI
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("oauth token request: %v", err),
			Err:     err,
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("oauth token request failed: %v", err),
			Err:     err,
		}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &ColabError{
			Kind:       ErrKindNetwork,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("read oauth token response: %v", err),
			Err:        err,
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := bodySnippet(body)
		switch resp.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
			return nil, &ColabError{
				Kind:       ErrKindAuth,
				StatusCode: resp.StatusCode,
				Message:    withSnippet(fmt.Sprintf("oauth token request rejected (HTTP %d)", resp.StatusCode), snippet),
			}
		default:
			return nil, &ColabError{
				Kind:       ErrKindNetwork,
				StatusCode: resp.StatusCode,
				Message:    withSnippet(fmt.Sprintf("oauth token request failed (HTTP %d)", resp.StatusCode), snippet),
			}
		}
	}

	var token TokenResponse
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, &ColabError{
			Kind:       ErrKindNetwork,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("decode oauth token response: %v", err),
			Err:        err,
		}
	}
	return &token, nil
}
