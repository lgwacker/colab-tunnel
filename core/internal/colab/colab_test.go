package colab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type capturedHTTP struct {
	method  string
	path    string
	query   url.Values
	headers http.Header
}

func TestBuildOAuthURL(t *testing.T) {
	wantScopes := []string{
		"openid",
		"https://www.googleapis.com/auth/userinfo.profile",
		"https://www.googleapis.com/auth/userinfo.email",
		"https://www.googleapis.com/auth/cloud-platform",
		"https://www.googleapis.com/auth/colaboratory",
		"https://www.googleapis.com/auth/drive.file",
	}

	for _, clientID := range []string{
		"123456-abcdef.apps.googleusercontent.com",
		"client+with/special=chars&more",
	} {
		raw := BuildOAuthURL(clientID)
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if u.Scheme != "https" || u.Host != "accounts.google.com" || u.Path != "/o/oauth2/auth" {
			t.Errorf("unexpected auth endpoint: %s", raw)
		}
		q := u.Query()
		if got := q.Get("client_id"); got != clientID {
			t.Errorf("client_id = %q, want %q", got, clientID)
		}
		if got := q.Get("redirect_uri"); got != RemoteRedirectURI {
			t.Errorf("redirect_uri = %q, want %q", got, RemoteRedirectURI)
		}
		if got := q.Get("response_type"); got != "code" {
			t.Errorf("response_type = %q, want code", got)
		}
		if got := q.Get("access_type"); got != "offline" {
			t.Errorf("access_type = %q, want offline", got)
		}
		if got := q.Get("prompt"); got != "consent" {
			t.Errorf("prompt = %q, want consent", got)
		}
		if got := q.Get("token_usage"); got != "remote" {
			t.Errorf("token_usage = %q, want remote", got)
		}
		gotScopes := strings.Split(q.Get("scope"), " ")
		if !slices.Equal(gotScopes, wantScopes) {
			t.Errorf("scope = %v, want %v", gotScopes, wantScopes)
		}
	}
}

func TestRefreshAccessToken(t *testing.T) {
	captured := make(chan capturedHTTP, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		captured <- capturedHTTP{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.PostForm,
			headers: r.Header.Clone(),
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"fresh-access","expires_in":3600,"token_type":"Bearer"}`)
	}))
	defer server.Close()

	token, err := RefreshAccessToken(context.Background(), server.Client(), server.URL+"/token", "client-1", "secret-1", "refresh-1")
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if token.AccessToken != "fresh-access" || token.ExpiresIn != 3600 || token.TokenType != "Bearer" || token.RefreshToken != "" {
		t.Fatalf("unexpected token: %+v", token)
	}

	req := <-captured
	if req.method != http.MethodPost {
		t.Errorf("method = %q, want POST", req.method)
	}
	if req.path != "/token" {
		t.Errorf("path = %q, want /token", req.path)
	}
	if got := req.headers.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", got)
	}
	wantForm := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"client-1"},
		"client_secret": {"secret-1"},
		"refresh_token": {"refresh-1"},
	}
	if !reflect.DeepEqual(req.query, wantForm) {
		t.Errorf("form = %v, want %v", req.query, wantForm)
	}
}

func TestRefreshAccessTokenDefaultTokenURI(t *testing.T) {
	var gotURL, gotMethod, gotContentType string
	var gotForm url.Values
	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		gotForm = form
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"a","expires_in":60,"token_type":"Bearer"}`)),
			Request:    r,
		}, nil
	})}

	token, err := RefreshAccessToken(context.Background(), httpClient, "", "cid", "csecret", "rtok")
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if token.AccessToken != "a" || token.ExpiresIn != 60 || token.TokenType != "Bearer" {
		t.Fatalf("unexpected token: %+v", token)
	}
	if gotURL != DefaultTokenURI {
		t.Errorf("token URL = %q, want %q", gotURL, DefaultTokenURI)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotContentType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", gotContentType)
	}
	if gotForm.Get("grant_type") != "refresh_token" || gotForm.Get("refresh_token") != "rtok" ||
		gotForm.Get("client_id") != "cid" || gotForm.Get("client_secret") != "csecret" {
		t.Errorf("unexpected form: %v", gotForm)
	}
}

func TestRefreshAccessTokenErrors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		wantKind ErrorKind
	}{
		{"400 bad request", http.StatusBadRequest, `{"error":"invalid_grant"}`, ErrKindAuth},
		{"401 unauthorized", http.StatusUnauthorized, `{"error":"unauthorized"}`, ErrKindAuth},
		{"403 forbidden", http.StatusForbidden, `{"error":"forbidden"}`, ErrKindAuth},
		{"500 server error", http.StatusInternalServerError, `boom`, ErrKindNetwork},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()

			token, err := RefreshAccessToken(context.Background(), server.Client(), server.URL, "cid", "csecret", "rtok")
			if token != nil {
				t.Fatalf("expected nil token, got %+v", token)
			}
			if err == nil {
				t.Fatal("expected error")
			}
			var ce *ColabError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *ColabError, got %T: %v", err, err)
			}
			if ce.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", ce.Kind, tc.wantKind)
			}
			if ce.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", ce.StatusCode, tc.status)
			}
			if ce.Message == "" {
				t.Error("Message is empty")
			}
			if IsConflict429(err) {
				t.Error("IsConflict429 = true, want false")
			}
		})
	}
}

func TestRefreshAccessTokenNetworkError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := server.URL
	server.Close()

	_, err := RefreshAccessToken(context.Background(), http.DefaultClient, deadURL, "cid", "csecret", "rtok")
	var ce *ColabError
	if !errors.As(err, &ce) || ce.Kind != ErrKindNetwork {
		t.Fatalf("expected ErrKindNetwork ColabError, got %v", err)
	}
}

func TestExchangeAuthCode(t *testing.T) {
	captured := make(chan capturedHTTP, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		captured <- capturedHTTP{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.PostForm,
			headers: r.Header.Clone(),
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"exchanged-access","refresh_token":"new-refresh","expires_in":1800,"token_type":"Bearer"}`)
	}))
	defer server.Close()

	token, err := ExchangeAuthCode(context.Background(), server.Client(), server.URL+"/token", "client-2", "secret-2", "auth-code-xyz")
	if err != nil {
		t.Fatalf("ExchangeAuthCode: %v", err)
	}
	if token.AccessToken != "exchanged-access" || token.RefreshToken != "new-refresh" ||
		token.ExpiresIn != 1800 || token.TokenType != "Bearer" {
		t.Fatalf("unexpected token: %+v", token)
	}

	req := <-captured
	if req.method != http.MethodPost {
		t.Errorf("method = %q, want POST", req.method)
	}
	if req.path != "/token" {
		t.Errorf("path = %q, want /token", req.path)
	}
	if got := req.headers.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", got)
	}
	wantForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"client-2"},
		"client_secret": {"secret-2"},
		"code":          {"auth-code-xyz"},
		"redirect_uri":  {RemoteRedirectURI},
	}
	if !reflect.DeepEqual(req.query, wantForm) {
		t.Errorf("form = %v, want %v", req.query, wantForm)
	}
}

func TestExchangeAuthCodeAuthError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"Bad Request"}`)
	}))
	defer server.Close()

	token, err := ExchangeAuthCode(context.Background(), server.Client(), server.URL, "cid", "csecret", "bad-code")
	if token != nil {
		t.Fatalf("expected nil token, got %+v", token)
	}
	var ce *ColabError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ColabError, got %T: %v", err, err)
	}
	if ce.Kind != ErrKindAuth || ce.StatusCode != http.StatusBadRequest {
		t.Fatalf("unexpected error: %+v", ce)
	}
	if ce.Message == "" {
		t.Error("Message is empty")
	}
}

func TestNewClientDefaults(t *testing.T) {
	client := NewClient(nil, "")
	if client.httpClient == nil {
		t.Error("expected default http client")
	}
	if client.colabDomain != DefaultColabDomain {
		t.Errorf("colabDomain = %q, want %q", client.colabDomain, DefaultColabDomain)
	}

	client = NewClient(http.DefaultClient, "https://example.test/")
	if client.colabDomain != "https://example.test" {
		t.Errorf("colabDomain = %q, want trailing slash trimmed", client.colabDomain)
	}
}

func TestListAssignments(t *testing.T) {
	const accessToken = "ya29.test-token"
	want := []Assignment{
		{
			Accelerator:  "NONE",
			Endpoint:     "cpu-endpoint-1",
			Variant:      0,
			MachineShape: 0,
			RuntimeProxyInfo: RuntimeProxyInfo{
				Token:                 "proxy-token-1",
				TokenExpiresInSeconds: 3600,
				URL:                   "https://runtime-1.example/",
			},
		},
		{
			Accelerator:  "T4",
			Endpoint:     "gpu-endpoint-1",
			Variant:      1,
			MachineShape: 1,
			RuntimeProxyInfo: RuntimeProxyInfo{
				Token:                 "proxy-token-2",
				TokenExpiresInSeconds: 1800,
				URL:                   "https://runtime-2.example/",
			},
		},
	}

	captured := make(chan capturedHTTP, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- capturedHTTP{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.URL.Query(),
			headers: r.Header.Clone(),
		}
		payload, err := json.Marshal(struct {
			Assignments []Assignment `json:"assignments"`
		}{Assignments: want})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(XSSIPrefix))
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	client := NewClient(server.Client(), server.URL)
	got, err := client.ListAssignments(context.Background(), accessToken)
	if err != nil {
		t.Fatalf("ListAssignments: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("assignments mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	req := <-captured
	if req.method != http.MethodGet {
		t.Errorf("method = %q, want GET", req.method)
	}
	if req.path != "/tun/m/assignments" {
		t.Errorf("path = %q, want /tun/m/assignments", req.path)
	}
	if req.query.Get("authuser") != "0" {
		t.Errorf("authuser = %q, want 0", req.query.Get("authuser"))
	}
	if got := req.headers.Get("Authorization"); got != "Bearer "+accessToken {
		t.Errorf("Authorization = %q, want %q", got, "Bearer "+accessToken)
	}
	if got := req.headers.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q, want application/json", got)
	}
	if got := req.headers.Get("X-Colab-Client-Agent"); got != "colab-cli" {
		t.Errorf("X-Colab-Client-Agent = %q, want colab-cli", got)
	}
}

func TestListAssignmentsWithoutXSSIPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"assignments":[{"accelerator":"NONE","endpoint":"cpu-1","variant":0,"machineShape":0,"runtimeProxyInfo":{"token":"t","tokenExpiresInSeconds":120,"url":"https://runtime.example"}}]}`)
	}))
	defer server.Close()

	client := NewClient(server.Client(), server.URL)
	got, err := client.ListAssignments(context.Background(), "tok")
	if err != nil {
		t.Fatalf("ListAssignments: %v", err)
	}
	if len(got) != 1 || got[0].Endpoint != "cpu-1" || got[0].RuntimeProxyInfo.Token != "t" ||
		got[0].RuntimeProxyInfo.TokenExpiresInSeconds != 120 || got[0].RuntimeProxyInfo.URL != "https://runtime.example" {
		t.Fatalf("unexpected assignments: %+v", got)
	}
}

func TestListAssignmentsXSSIPrefixTrimming(t *testing.T) {
	const wantEndpoint = "cpu-prefixed-1"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, XSSIPrefix+`{"assignments":[{"accelerator":"NONE","endpoint":"`+wantEndpoint+`","variant":0,"machineShape":0,"runtimeProxyInfo":{"token":"tok","tokenExpiresInSeconds":60,"url":"https://runtime.example"}}]}`)
	}))
	defer server.Close()

	client := NewClient(server.Client(), server.URL)
	got, err := client.ListAssignments(context.Background(), "tok")
	if err != nil {
		t.Fatalf("ListAssignments: %v", err)
	}
	if len(got) != 1 || got[0].Endpoint != wantEndpoint {
		t.Fatalf("ListAssignments = %+v, want single endpoint %q", got, wantEndpoint)
	}
}

func TestBodySnippetLargeBody(t *testing.T) {
	large := bytes.Repeat([]byte("x"), 1<<20)
	got := bodySnippet(large)
	if len(got) != 203 || !strings.HasSuffix(got, "...") {
		t.Fatalf("bodySnippet(1 MiB) len=%d suffix=%q, want 200 runes plus ellipsis", len(got), got[len(got)-3:])
	}

	// Bytes beyond the 4096-byte cap must be ignored before trimming.
	beyondCap := append(bytes.Repeat([]byte(" "), 4096), []byte("visible")...)
	if got := bodySnippet(beyondCap); got != "" {
		t.Fatalf("bodySnippet(4096 spaces + visible) = %q, want empty after 4096-byte cap", got)
	}
}

func TestListAssignmentsEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(XSSIPrefix))
		_, _ = io.WriteString(w, `{"assignments":[]}`)
	}))
	defer server.Close()

	client := NewClient(server.Client(), server.URL)
	got, err := client.ListAssignments(context.Background(), "tok")
	if err != nil {
		t.Fatalf("ListAssignments: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty assignments, got %+v", got)
	}
}

func TestListAssignmentsErrors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantKind ErrorKind
	}{
		{"401 unauthorized", http.StatusUnauthorized, ErrKindAuth},
		{"403 forbidden", http.StatusForbidden, ErrKindAuth},
		{"404 not found", http.StatusNotFound, ErrKindNotFound},
		{"502 bad gateway", http.StatusBadGateway, ErrKindBadGateway},
		{"500 server error", http.StatusInternalServerError, ErrKindNetwork},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "error body")
			}))
			defer server.Close()

			client := NewClient(server.Client(), server.URL)
			got, err := client.ListAssignments(context.Background(), "tok")
			if got != nil {
				t.Fatalf("expected nil assignments, got %+v", got)
			}
			var ce *ColabError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *ColabError, got %T: %v", err, err)
			}
			if ce.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", ce.Kind, tc.wantKind)
			}
			if ce.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", ce.StatusCode, tc.status)
			}
			if ce.Message == "" {
				t.Error("Message is empty")
			}
			if IsConflict429(err) {
				t.Error("IsConflict429 = true, want false")
			}
		})
	}
}

func TestListAssignmentsNetworkAndContextErrors(t *testing.T) {
	t.Run("network error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := server.URL
		server.Close()

		client := NewClient(http.DefaultClient, deadURL)
		_, err := client.ListAssignments(context.Background(), "tok")
		var ce *ColabError
		if !errors.As(err, &ce) || ce.Kind != ErrKindNetwork {
			t.Fatalf("expected ErrKindNetwork ColabError, got %v", err)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		client := NewClient(server.Client(), server.URL)
		_, err := client.ListAssignments(ctx, "tok")
		var ce *ColabError
		if !errors.As(err, &ce) || ce.Kind != ErrKindNetwork {
			t.Fatalf("expected ErrKindNetwork ColabError, got %v", err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected error chain to contain context.Canceled, got %v", err)
		}
	})
}

func TestValidateCPUOnly(t *testing.T) {
	tests := []struct {
		name       string
		assignment Assignment
		wantErr    bool
	}{
		{"cpu none", Assignment{Accelerator: "NONE", Variant: 0, Endpoint: "e"}, false},
		{"cpu none lowercase spaces", Assignment{Accelerator: "  none  ", Variant: 0, Endpoint: "e"}, false},
		{"gpu T4 variant 1", Assignment{Accelerator: "T4", Variant: 1, Endpoint: "e"}, true},
		{"gpu variant 1 none accelerator", Assignment{Accelerator: "NONE", Variant: 1, Endpoint: "e"}, true},
		{"gpu variant 0 T4", Assignment{Accelerator: "T4", Variant: 0, Endpoint: "e"}, true},
		{"tpu V5E1 variant 2", Assignment{Accelerator: "V5E1", Variant: 2, Endpoint: "e"}, true},
		{"tpu variant 2 none accelerator", Assignment{Accelerator: "NONE", Variant: 2, Endpoint: "e"}, true},
		{"empty accelerator rejected", Assignment{Accelerator: "", Variant: 0, Endpoint: "e"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCPUOnly(tc.assignment)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				var ce *ColabError
				if !errors.As(err, &ce) || ce.Kind != ErrKindPolicy {
					t.Fatalf("expected ErrKindPolicy ColabError, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestFindCPUAssignment(t *testing.T) {
	cpuA := Assignment{Accelerator: "NONE", Variant: 0, Endpoint: "cpu-a", MachineShape: 0}
	cpuB := Assignment{Accelerator: "none", Variant: 0, Endpoint: "cpu-b", MachineShape: 1}
	gpu := Assignment{Accelerator: "T4", Variant: 1, Endpoint: "gpu-a"}
	tpu := Assignment{Accelerator: "V5E1", Variant: 2, Endpoint: "tpu-a"}

	assertKind := func(t *testing.T, err error, want ErrorKind) {
		t.Helper()
		var ce *ColabError
		if !errors.As(err, &ce) || ce.Kind != want {
			t.Fatalf("expected %q ColabError, got %v", want, err)
		}
	}

	t.Run("preferred endpoint found", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{gpu, cpuA, cpuB}, "cpu-b")
		if err != nil {
			t.Fatalf("FindCPUAssignment: %v", err)
		}
		if got == nil || got.Endpoint != "cpu-b" {
			t.Fatalf("unexpected assignment: %+v", got)
		}
	})

	t.Run("preferred endpoint rejects gpu", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{gpu, cpuA}, "gpu-a")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindPolicy)
	})

	t.Run("preferred endpoint rejects tpu", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{tpu, cpuA}, "tpu-a")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindPolicy)
	})

	t.Run("preferred endpoint missing", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{cpuA, gpu}, "does-not-exist")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindNotFound)
	})

	t.Run("preferred endpoint missing from empty list", func(t *testing.T) {
		got, err := FindCPUAssignment(nil, "cpu-a")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindNotFound)
	})

	t.Run("first cpu only when no preference", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{gpu, cpuA, cpuB}, "")
		if err != nil {
			t.Fatalf("FindCPUAssignment: %v", err)
		}
		if got == nil || got.Endpoint != "cpu-a" {
			t.Fatalf("unexpected assignment: %+v", got)
		}
	})

	t.Run("empty list", func(t *testing.T) {
		got, err := FindCPUAssignment(nil, "")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindNotFound)
	})

	t.Run("all non cpu", func(t *testing.T) {
		got, err := FindCPUAssignment([]Assignment{gpu, tpu}, "")
		if got != nil {
			t.Fatalf("expected nil assignment, got %+v", got)
		}
		assertKind(t, err, ErrKindPolicy)
	})
}

func TestColabErrorAndIsConflict429(t *testing.T) {
	sentinel := errors.New("boom")
	err := &ColabError{
		Kind:       ErrKindConflict429,
		StatusCode: http.StatusTooManyRequests,
		Message:    "conflict",
		Limit:      5,
		Err:        sentinel,
	}
	if got := err.Error(); got != "conflict" {
		t.Errorf("Error() = %q, want conflict", got)
	}
	if !errors.Is(err, sentinel) {
		t.Error("errors.Is(err, sentinel) = false, want true")
	}
	if !IsConflict429(err) {
		t.Error("IsConflict429(err) = false, want true")
	}
	if !IsConflict429(fmt.Errorf("wrapped: %w", err)) {
		t.Error("IsConflict429(wrapped) = false, want true")
	}
	if IsConflict429(nil) {
		t.Error("IsConflict429(nil) = true, want false")
	}
	if IsConflict429(&ColabError{Kind: ErrKindAuth}) {
		t.Error("IsConflict429(auth error) = true, want false")
	}
	if IsConflict429(errors.New("plain")) {
		t.Error("IsConflict429(plain error) = true, want false")
	}

	var nilErr *ColabError
	if got := nilErr.Error(); got != "" {
		t.Errorf("nil ColabError.Error() = %q, want empty", got)
	}
	if nilErr.Unwrap() != nil {
		t.Error("nil ColabError.Unwrap() != nil")
	}
	fallback := &ColabError{Kind: ErrKindNotFound, StatusCode: http.StatusNotFound}
	if got := fallback.Error(); got == "" || !strings.Contains(got, "404") {
		t.Errorf("fallback Error() = %q, want status included", got)
	}
}

func TestBuildSSHWSURL(t *testing.T) {
	tests := []struct {
		name       string
		runtimeURL string
		token      string
		wantScheme string
		wantHost   string
	}{
		{
			name:       "https to wss with token encoding",
			runtimeURL: "https://runtime-123.example.com/some/path?x=1#frag",
			token:      "tok+en/with=special&chars",
			wantScheme: "wss",
			wantHost:   "runtime-123.example.com",
		},
		{
			name:       "http to ws for local tests",
			runtimeURL: "http://127.0.0.1:8080",
			token:      "plain-token",
			wantScheme: "ws",
			wantHost:   "127.0.0.1:8080",
		},
		{
			name:       "already wss",
			runtimeURL: "wss://runtime.example.com",
			token:      "t",
			wantScheme: "wss",
			wantHost:   "runtime.example.com",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := BuildSSHWSURL(tc.runtimeURL, tc.token)
			if err != nil {
				t.Fatalf("BuildSSHWSURL: %v", err)
			}
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", raw, err)
			}
			if u.Scheme != tc.wantScheme {
				t.Errorf("scheme = %q, want %q", u.Scheme, tc.wantScheme)
			}
			if u.Host != tc.wantHost {
				t.Errorf("host = %q, want %q", u.Host, tc.wantHost)
			}
			if u.Path != "/colab/ssh" {
				t.Errorf("path = %q, want /colab/ssh", u.Path)
			}
			if u.Fragment != "" {
				t.Errorf("fragment = %q, want empty", u.Fragment)
			}
			q := u.Query()
			if got := q.Get("colab-runtime-proxy-token"); got != tc.token {
				t.Errorf("colab-runtime-proxy-token = %q, want %q", got, tc.token)
			}
			if got := q["colab-client-agent"]; !slices.Equal(got, []string{"colab-cli", "ssh-mode-proxy"}) {
				t.Errorf("colab-client-agent = %v, want [colab-cli ssh-mode-proxy]", got)
			}
		})
	}

	for _, raw := range []string{"", "ftp://example.com", "https://", "://bad"} {
		if got, err := BuildSSHWSURL(raw, "tok"); err == nil {
			t.Errorf("BuildSSHWSURL(%q) = %q, want error", raw, got)
		}
	}
}

func TestDialSSHWebSocketStreaming(t *testing.T) {
	const pubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@example"
	const proxyToken = "tok+en/with=special&chars"
	payload := bytes.Repeat([]byte("0123456789abcdef"), 300) // 4800 bytes
	clientMsg := []byte("from-client-\x00\x01\xff")

	captured := make(chan capturedHTTP, 1)
	received := make(chan []byte, 1)
	serverDone := make(chan error, 1)

	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- capturedHTTP{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.URL.Query(),
			headers: r.Header.Clone(),
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			serverDone <- fmt.Errorf("upgrade: %w", err)
			return
		}
		defer ws.Close()

		if err := ws.WriteMessage(websocket.TextMessage, []byte("hello-text")); err != nil {
			serverDone <- fmt.Errorf("write text: %w", err)
			return
		}
		for _, chunk := range [][]byte{payload[:100], payload[100:2000], payload[2000:]} {
			if err := ws.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
				serverDone <- fmt.Errorf("write binary: %w", err)
				return
			}
		}

		mt, data, err := ws.ReadMessage()
		if err != nil {
			serverDone <- fmt.Errorf("read client message: %w", err)
			return
		}
		if mt != websocket.BinaryMessage {
			serverDone <- fmt.Errorf("client message type = %d, want binary", mt)
			return
		}
		received <- data

		if err := ws.WriteMessage(websocket.BinaryMessage, append([]byte("echo:"), data...)); err != nil {
			serverDone <- fmt.Errorf("write echo: %w", err)
			return
		}
		if err := ws.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"),
			time.Now().Add(time.Second),
		); err != nil {
			serverDone <- fmt.Errorf("write close: %w", err)
			return
		}
		serverDone <- nil
	}))
	defer server.Close()

	conn, err := DialSSHWebSocket(context.Background(), nil, server.URL, proxyToken, pubKey)
	if err != nil {
		t.Fatalf("DialSSHWebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if conn.LocalAddr() == nil {
		t.Error("LocalAddr() = nil")
	}
	if conn.RemoteAddr() == nil {
		t.Error("RemoteAddr() = nil")
	}

	req := <-captured
	if req.method != http.MethodGet {
		t.Errorf("method = %q, want GET", req.method)
	}
	if req.path != "/colab/ssh" {
		t.Errorf("path = %q, want /colab/ssh", req.path)
	}
	if got := req.headers.Get("X-Colab-Ssh-Pubkey"); got != pubKey {
		t.Errorf("X-Colab-Ssh-Pubkey = %q, want %q", got, pubKey)
	}
	if got := req.headers.Get("X-Colab-Client-Agent"); got != "colab-cli" {
		t.Errorf("X-Colab-Client-Agent = %q, want colab-cli", got)
	}
	if got := req.query.Get("colab-runtime-proxy-token"); got != proxyToken {
		t.Errorf("colab-runtime-proxy-token = %q, want %q", got, proxyToken)
	}
	if got := req.query["colab-client-agent"]; !slices.Equal(got, []string{"colab-cli", "ssh-mode-proxy"}) {
		t.Errorf("colab-client-agent = %v, want [colab-cli ssh-mode-proxy]", got)
	}

	// Read across text + multiple binary frames using a tiny buffer to force
	// partial reads within frames.
	expected := append([]byte("hello-text"), payload...)
	var got []byte
	buf := make([]byte, 7)
	for len(got) < len(expected) {
		n, err := conn.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			t.Fatalf("Read after %d/%d bytes: %v", len(got), len(expected), err)
		}
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("streamed bytes mismatch: got %d bytes, want %d", len(got), len(expected))
	}

	n, err := conn.Write(clientMsg)
	if err != nil || n != len(clientMsg) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(clientMsg))
	}
	select {
	case gotMsg := <-received:
		if !bytes.Equal(gotMsg, clientMsg) {
			t.Fatalf("server received %x, want %x", gotMsg, clientMsg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive client message")
	}

	echoExpected := append([]byte("echo:"), clientMsg...)
	echoGot := make([]byte, len(echoExpected))
	if _, err := io.ReadFull(conn, echoGot); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(echoGot, echoExpected) {
		t.Fatalf("echo = %x, want %x", echoGot, echoExpected)
	}

	if _, err := conn.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("Read after clean close = %v, want io.EOF", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server handler did not finish")
	}
}

func TestDialSSHWebSocketConcurrentReadWrite(t *testing.T) {
	const (
		writers   = 8
		perWriter = 25
		msgSize   = 64
	)

	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt != websocket.BinaryMessage {
				continue
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, data); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	conn, err := DialSSHWebSocket(context.Background(), nil, server.URL, "tok", "ssh-ed25519 AAAA test")
	if err != nil {
		t.Fatalf("DialSSHWebSocket: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	total := writers * perWriter * msgSize
	readResult := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, total)
		if _, err := io.ReadFull(conn, buf); err != nil {
			readErr <- err
			return
		}
		readResult <- buf
	}()

	expectedCounts := make(map[string]int, writers*perWriter)
	var wg sync.WaitGroup
	writeErr := make(chan error, writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				payload := make([]byte, msgSize)
				copy(payload, fmt.Sprintf("w%02d-i%02d-", id, i))
				if n, err := conn.Write(payload); err != nil || n != len(payload) {
					writeErr <- fmt.Errorf("writer %d iter %d: Write = (%d, %v)", id, i, n, err)
					return
				}
			}
		}(w)
	}
	for w := 0; w < writers; w++ {
		for i := 0; i < perWriter; i++ {
			key := fmt.Sprintf("w%02d-i%02d-", w, i)
			expectedCounts[key+strings.Repeat("\x00", msgSize-len(key))]++
		}
	}
	wg.Wait()
	close(writeErr)
	for err := range writeErr {
		t.Fatal(err)
	}

	var got []byte
	select {
	case got = <-readResult:
	case err := <-readErr:
		t.Fatalf("read echoed stream: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for echoed bytes")
	}

	gotCounts := make(map[string]int, writers*perWriter)
	for off := 0; off < len(got); off += msgSize {
		gotCounts[string(got[off:off+msgSize])]++
	}
	if !maps.Equal(expectedCounts, gotCounts) {
		t.Fatalf("echoed message multiset mismatch: got %d distinct messages, want %d", len(gotCounts), len(expectedCounts))
	}
}

func TestDialSSHWebSocketHandshakeErrors(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantKind     ErrorKind
		wantLimit    int
		wantConflict bool
	}{
		{
			name:         "429 with session limit",
			status:       http.StatusTooManyRequests,
			body:         `{"error":"already-active-session","limit":3}`,
			wantKind:     ErrKindConflict429,
			wantLimit:    3,
			wantConflict: true,
		},
		{
			name:         "429 with max limit",
			status:       http.StatusTooManyRequests,
			body:         `{"error":"already-active-session","limit":5}`,
			wantKind:     ErrKindConflict429,
			wantLimit:    5,
			wantConflict: true,
		},
		{
			name:         "429 plain body",
			status:       http.StatusTooManyRequests,
			body:         `too many sessions`,
			wantKind:     ErrKindConflict429,
			wantLimit:    0,
			wantConflict: true,
		},
		{
			name:         "429 other json error",
			status:       http.StatusTooManyRequests,
			body:         `{"error":"other","limit":4}`,
			wantKind:     ErrKindConflict429,
			wantLimit:    0,
			wantConflict: true,
		},
		{
			name:         "429 non-integer limit",
			status:       http.StatusTooManyRequests,
			body:         `{"error":"already-active-session","limit":"3"}`,
			wantKind:     ErrKindConflict429,
			wantLimit:    0,
			wantConflict: true,
		},
		{
			name:         "401 unauthorized",
			status:       http.StatusUnauthorized,
			body:         "unauthorized",
			wantKind:     ErrKindAuth,
			wantConflict: false,
		},
		{
			name:         "403 forbidden",
			status:       http.StatusForbidden,
			body:         "forbidden",
			wantKind:     ErrKindAuth,
			wantConflict: false,
		},
		{
			name:         "404 not found",
			status:       http.StatusNotFound,
			body:         "not found",
			wantKind:     ErrKindNotFound,
			wantConflict: false,
		},
		{
			name:         "502 bad gateway",
			status:       http.StatusBadGateway,
			body:         "bad gateway",
			wantKind:     ErrKindBadGateway,
			wantConflict: false,
		},
		{
			name:         "500 unexpected",
			status:       http.StatusInternalServerError,
			body:         "boom",
			wantKind:     ErrKindNetwork,
			wantConflict: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()

			conn, err := DialSSHWebSocket(context.Background(), nil, server.URL, "tok", "ssh-ed25519 AAAA test")
			if conn != nil {
				conn.Close()
				t.Fatalf("expected nil conn, got %T", conn)
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var ce *ColabError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *ColabError, got %T: %v", err, err)
			}
			if ce.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", ce.Kind, tc.wantKind)
			}
			if ce.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", ce.StatusCode, tc.status)
			}
			if ce.Limit != tc.wantLimit {
				t.Errorf("Limit = %d, want %d", ce.Limit, tc.wantLimit)
			}
			if ce.Message == "" {
				t.Error("Message is empty")
			}
			if got := IsConflict429(err); got != tc.wantConflict {
				t.Errorf("IsConflict429 = %v, want %v", got, tc.wantConflict)
			}
		})
	}
}

func TestDialSSHWebSocketNetworkAndContextErrors(t *testing.T) {
	t.Run("connection refused", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := server.URL
		server.Close()

		conn, err := DialSSHWebSocket(context.Background(), nil, deadURL, "tok", "ssh-ed25519 AAAA test")
		if conn != nil {
			conn.Close()
			t.Fatalf("expected nil conn, got %T", conn)
		}
		var ce *ColabError
		if !errors.As(err, &ce) || ce.Kind != ErrKindNetwork {
			t.Fatalf("expected ErrKindNetwork ColabError, got %v", err)
		}
	})

	t.Run("invalid runtime url", func(t *testing.T) {
		conn, err := DialSSHWebSocket(context.Background(), nil, "ftp://example.com", "tok", "key")
		if conn != nil {
			conn.Close()
			t.Fatalf("expected nil conn, got %T", conn)
		}
		if err == nil {
			t.Fatal("expected error for unsupported scheme")
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		conn, err := DialSSHWebSocket(ctx, nil, server.URL, "tok", "key")
		if conn != nil {
			conn.Close()
			t.Fatalf("expected nil conn, got %T", conn)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled in error chain, got %v", err)
		}
	})
}

func TestStaleSSHDCleanupCodeMatchesReference(t *testing.T) {
	const want = "\n" +
		"import os\n" +
		"import signal\n" +
		"import subprocess\n" +
		"import time\n" +
		"\n" +
		"def _stale_sshd_pids():\n" +
		"    ps = subprocess.run([\"ps\", \"-eo\", \"pid=,args=\"], capture_output=True, text=True).stdout\n" +
		"    pids = []\n" +
		"    for line in ps.splitlines():\n" +
		"        pid, _, args = line.strip().partition(\" \")\n" +
		"        args = args.lstrip()\n" +
		"        if not args.startswith(\"sshd: \") or \"[listener]\" in args:\n" +
		"            continue\n" +
		"        pids.append(pid)\n" +
		"    return pids\n" +
		"\n" +
		"killed = []\n" +
		"for pid in _stale_sshd_pids():\n" +
		"    try:\n" +
		"        os.kill(int(pid), signal.SIGTERM)\n" +
		"        killed.append(pid)\n" +
		"    except (ProcessLookupError, PermissionError, ValueError):\n" +
		"        pass\n" +
		"time.sleep(1)\n" +
		"force_killed = []\n" +
		"for pid in _stale_sshd_pids():\n" +
		"    try:\n" +
		"        os.kill(int(pid), signal.SIGKILL)\n" +
		"        force_killed.append(pid)\n" +
		"    except (ProcessLookupError, PermissionError, ValueError):\n" +
		"        pass\n" +
		"print(\"killed=\" + \",\".join(killed) + \";sigkill=\" + \",\".join(force_killed))\n"
	if StaleSSHDCleanupCode != want {
		t.Fatalf("StaleSSHDCleanupCode does not match reference script:\n got: %q\nwant: %q", StaleSSHDCleanupCode, want)
	}

	for _, token := range []string{
		"signal.SIGTERM",
		"time.sleep(1)",
		"signal.SIGKILL",
		`args.startswith("sshd: ")`,
		`"[listener]" in args`,
		`ps = subprocess.run(["ps", "-eo", "pid=,args="]`,
	} {
		if !strings.Contains(StaleSSHDCleanupCode, token) {
			t.Errorf("StaleSSHDCleanupCode missing %q", token)
		}
	}
	if got := strings.Count(StaleSSHDCleanupCode, "_stale_sshd_pids()"); got != 3 {
		t.Errorf("_stale_sshd_pids() occurrences = %d, want 3 (definition + two phase scans)", got)
	}
	termIdx := strings.Index(StaleSSHDCleanupCode, "signal.SIGTERM")
	sleepIdx := strings.Index(StaleSSHDCleanupCode, "time.sleep(1)")
	killIdx := strings.Index(StaleSSHDCleanupCode, "signal.SIGKILL")
	if !(termIdx >= 0 && termIdx < sleepIdx && sleepIdx < killIdx) {
		t.Errorf("expected SIGTERM, time.sleep(1), SIGKILL in order, got indexes %d/%d/%d", termIdx, sleepIdx, killIdx)
	}
}

func sendJupyterFrame(t *testing.T, ws *websocket.Conn, parentMsgID, msgType string, content map[string]any) {
	t.Helper()
	payload := map[string]any{
		"header": map[string]any{
			"msg_id":   randomID(),
			"msg_type": msgType,
			"session":  "mock-kernel-session",
			"username": "kernel",
			"date":     time.Now().UTC().Format(time.RFC3339Nano),
			"version":  "5.3",
		},
		"parent_header": map[string]any{"msg_id": parentMsgID},
		"metadata":      map[string]any{},
		"content":       content,
		"channel":       "iopub",
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Errorf("marshal jupyter frame: %v", err)
		return
	}
	if err := ws.WriteMessage(websocket.TextMessage, data); err != nil {
		t.Errorf("write jupyter frame: %v", err)
	}
}

// holdWebSocketOpen blocks a test WebSocket server handler until the client
// closes the connection, keeping the socket open after a terminal frame while
// letting the handler return promptly instead of sleeping a fixed duration.
func holdWebSocketOpen(ws *websocket.Conn) {
	for {
		if _, _, err := ws.ReadMessage(); err != nil {
			return
		}
	}
}

func decodeExecuteRequest(t *testing.T, data []byte) (jupyterMessage, jupyterExecuteContent) {
	t.Helper()
	var msg jupyterMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("decode execute_request message: %v", err)
	}
	var content jupyterExecuteContent
	if err := json.Unmarshal(msg.Content, &content); err != nil {
		t.Fatalf("decode execute_request content: %v", err)
	}
	return msg, content
}

func TestDialKernelChannelsReadLimit(t *testing.T) {
	const limit = 1 << 20
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if err := ws.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("a"), limit)); err != nil {
			return
		}
		if err := ws.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("b"), limit+1)); err != nil {
			return
		}
		holdWebSocketOpen(ws)
	}))
	defer server.Close()

	ws, err := dialKernelChannels(context.Background(), websocket.DefaultDialer, server.URL, "kernel-1", "token", "session")
	if err != nil {
		t.Fatalf("dialKernelChannels: %v", err)
	}
	defer ws.Close()
	if err := ws.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	msgType, data, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read exact-limit frame: %v", err)
	}
	if msgType != websocket.BinaryMessage || len(data) != limit {
		t.Fatalf("exact-limit frame type=%d len=%d, want binary/%d", msgType, len(data), limit)
	}
	if _, _, err := ws.ReadMessage(); err == nil {
		t.Fatal("read frame exceeding 1 MiB read limit succeeded")
	} else if !strings.Contains(err.Error(), "read limit exceeded") {
		t.Fatalf("over-limit error = %v, want read limit exceeded", err)
	}
}

func TestDialSSHWebSocketReadLimit(t *testing.T) {
	const limit = 8 << 20
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if err := ws.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("a"), limit)); err != nil {
			return
		}
		if err := ws.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("b"), limit+1)); err != nil {
			return
		}
		holdWebSocketOpen(ws)
	}))
	defer server.Close()

	conn, err := DialSSHWebSocket(context.Background(), websocket.DefaultDialer, server.URL, "tok", "key")
	if err != nil {
		t.Fatalf("DialSSHWebSocket: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, limit)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read exact-limit frame: %v", err)
	}
	if buf[0] != 'a' || buf[len(buf)-1] != 'a' {
		t.Fatalf("exact-limit frame content corrupt: first=%q last=%q", buf[0], buf[len(buf)-1])
	}
	one := make([]byte, 1)
	if _, err := conn.Read(one); err == nil {
		t.Fatal("read frame exceeding 8 MiB read limit succeeded")
	} else if !strings.Contains(err.Error(), "read limit exceeded") {
		t.Fatalf("over-limit error = %v, want read limit exceeded", err)
	}
}

func TestCleanupStaleSSHDExistingKernel(t *testing.T) {
	const proxyToken = "proxy-token-123"
	var mu sync.Mutex
	var requests []string
	var apiHeaders http.Header
	var wsHeaders http.Header
	var wsQuery url.Values
	var gotSession string
	executeCh := make(chan jupyterMessage, 1)
	executeContentCh := make(chan jupyterExecuteContent, 1)

	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()

		switch r.URL.Path {
		case "/api/kernels":
			if r.Method != http.MethodGet {
				http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
				return
			}
			mu.Lock()
			apiHeaders = r.Header.Clone()
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"kernel-existing","name":"python3"}]`)
		case "/api/kernels/kernel-existing/channels":
			mu.Lock()
			wsHeaders = r.Header.Clone()
			wsQuery = r.URL.Query()
			mu.Unlock()
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg jupyterMessage
			var content jupyterExecuteContent
			if err := json.Unmarshal(data, &msg); err != nil {
				return
			}
			if err := json.Unmarshal(msg.Content, &content); err != nil {
				return
			}
			executeCh <- msg
			executeContentCh <- content

			sendJupyterFrame(t, ws, msg.Header.MsgID, "status", map[string]any{"execution_state": "busy"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stdout", "text": "killed=123,"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stdout", "text": "456\n"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stderr", "text": "stderr-noise\n"})
			sendJupyterFrame(t, ws, "other-msg-id", "stream", map[string]any{"name": "stdout", "text": "wrong-parent\n"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "status", map[string]any{"execution_state": "idle"})
			// Keep the socket open after idle so the client must stop on its own.
			holdWebSocketOpen(ws)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, proxyToken, "")
	if err != nil {
		t.Fatalf("CleanupStaleSSHD: %v", err)
	}
	if out != "killed=123,456\n" {
		t.Fatalf("stdout = %q, want %q", out, "killed=123,456\n")
	}

	select {
	case msg := <-executeCh:
		if msg.Header.MsgType != "execute_request" {
			t.Errorf("header.msg_type = %q, want execute_request", msg.Header.MsgType)
		}
		if msg.Header.MsgID == "" || msg.Header.Session == "" {
			t.Errorf("msg_id/session must be non-empty, got %q/%q", msg.Header.MsgID, msg.Header.Session)
		}
		gotSession = msg.Header.Session
		if msg.Header.MsgID == msg.Header.Session {
			t.Error("msg_id and session should be distinct unique IDs")
		}
		if msg.ParentHeader.MsgID != "" {
			t.Errorf("parent_header.msg_id = %q, want empty", msg.ParentHeader.MsgID)
		}
		if msg.Channel != "shell" {
			t.Errorf("channel = %q, want shell", msg.Channel)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive execute_request")
	}

	content := <-executeContentCh
	if content.Code != StaleSSHDCleanupCode {
		t.Errorf("execute_request code does not match StaleSSHDCleanupCode")
	}
	if content.Silent {
		t.Error("silent = true, want false")
	}
	if content.StoreHistory {
		t.Error("store_history = true, want false")
	}
	if content.AllowStdin {
		t.Error("allow_stdin = true, want false")
	}
	if content.UserExpressions == nil {
		t.Error("user_expressions = nil, want empty object")
	}

	mu.Lock()
	defer mu.Unlock()
	if got := apiHeaders.Get("X-Colab-Client-Agent"); got != "colab-cli" {
		t.Errorf("kernel API X-Colab-Client-Agent = %q, want colab-cli", got)
	}
	if got := apiHeaders.Get("X-Colab-Runtime-Proxy-Token"); got != proxyToken {
		t.Errorf("kernel API X-Colab-Runtime-Proxy-Token = %q, want %q", got, proxyToken)
	}
	if got := wsHeaders.Get("X-Colab-Client-Agent"); got != "colab-cli" {
		t.Errorf("channels X-Colab-Client-Agent = %q, want colab-cli", got)
	}
	if got := wsHeaders.Get("X-Colab-Runtime-Proxy-Token"); got != proxyToken {
		t.Errorf("channels X-Colab-Runtime-Proxy-Token = %q, want %q", got, proxyToken)
	}
	if got := wsQuery.Get("colab-runtime-proxy-token"); got != proxyToken {
		t.Errorf("channels colab-runtime-proxy-token = %q, want %q", got, proxyToken)
	}
	if got := wsQuery.Get("session_id"); got == "" || got != gotSession {
		t.Errorf("channels session_id = %q, want non-empty and equal to execute_request header.session %q", got, gotSession)
	}
	wantRequests := []string{
		"GET /api/kernels",
		"GET /api/kernels/kernel-existing/channels",
	}
	if !slices.Equal(requests, wantRequests) {
		t.Errorf("requests = %v, want %v", requests, wantRequests)
	}
}

func TestCleanupStaleSSHDCreatesKernelWhenNone(t *testing.T) {
	const proxyToken = "proxy-token-new"
	var mu sync.Mutex
	var requests []string
	var postBody string
	var postHeaders http.Header
	executeContentCh := make(chan jupyterExecuteContent, 1)

	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()

		switch r.URL.Path {
		case "/api/kernels":
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[]`)
			case http.MethodPost:
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				postBody = string(body)
				postHeaders = r.Header.Clone()
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id":"kernel-new","name":"python3"}`)
			default:
				http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			}
		case "/api/kernels/kernel-new/channels":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg jupyterMessage
			var content jupyterExecuteContent
			if err := json.Unmarshal(data, &msg); err != nil {
				return
			}
			if err := json.Unmarshal(msg.Content, &content); err != nil {
				return
			}
			executeContentCh <- content

			sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stdout", "text": "killed=42\n"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "execute_reply", map[string]any{"status": "ok", "execution_count": 1})
			// Keep the socket open after execute_reply so the client must stop on it.
			holdWebSocketOpen(ws)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, proxyToken, "")
	if err != nil {
		t.Fatalf("CleanupStaleSSHD: %v", err)
	}
	if out != "killed=42\n" {
		t.Fatalf("stdout = %q, want %q", out, "killed=42\n")
	}

	select {
	case content := <-executeContentCh:
		if content.Code != StaleSSHDCleanupCode {
			t.Error("execute_request code does not match StaleSSHDCleanupCode")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive execute_request")
	}

	mu.Lock()
	defer mu.Unlock()
	if strings.TrimSpace(postBody) != "{}" {
		t.Errorf("POST /api/kernels body = %q, want {}", postBody)
	}
	if got := postHeaders.Get("Content-Type"); got != "application/json" {
		t.Errorf("POST Content-Type = %q, want application/json", got)
	}
	if got := postHeaders.Get("X-Colab-Client-Agent"); got != "colab-cli" {
		t.Errorf("POST X-Colab-Client-Agent = %q, want colab-cli", got)
	}
	if got := postHeaders.Get("X-Colab-Runtime-Proxy-Token"); got != proxyToken {
		t.Errorf("POST X-Colab-Runtime-Proxy-Token = %q, want %q", got, proxyToken)
	}
	wantRequests := []string{
		"GET /api/kernels",
		"POST /api/kernels",
		"GET /api/kernels/kernel-new/channels",
	}
	if !slices.Equal(requests, wantRequests) {
		t.Errorf("requests = %v, want %v", requests, wantRequests)
	}
}

func TestCleanupStaleSSHDWithProvidedKernelID(t *testing.T) {
	const (
		proxyToken = "proxy-token-provided"
		kernelID   = "provided-kernel-id"
	)
	var mu sync.Mutex
	var requests []string
	var kernelListCalled bool
	executeContentCh := make(chan jupyterExecuteContent, 1)

	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/api/kernels" {
			kernelListCalled = true
		}
		mu.Unlock()

		if r.URL.Path != "/api/kernels/"+kernelID+"/channels" {
			http.NotFound(w, r)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var msg jupyterMessage
		var content jupyterExecuteContent
		if err := json.Unmarshal(data, &msg); err != nil {
			return
		}
		if err := json.Unmarshal(msg.Content, &content); err != nil {
			return
		}
		executeContentCh <- content
		sendJupyterFrame(t, ws, msg.Header.MsgID, "execute_reply", map[string]any{"status": "ok", "execution_count": 1})
		holdWebSocketOpen(ws)
	}))
	defer server.Close()

	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, proxyToken, kernelID)
	if err != nil {
		t.Fatalf("CleanupStaleSSHD: %v", err)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
	select {
	case content := <-executeContentCh:
		if content.Code != StaleSSHDCleanupCode {
			t.Error("execute_request code does not match StaleSSHDCleanupCode")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive execute_request")
	}

	mu.Lock()
	defer mu.Unlock()
	if kernelListCalled {
		t.Error("GET /api/kernels was called even though kernelID was provided")
	}
	wantRequests := []string{"GET /api/kernels/" + kernelID + "/channels"}
	if !slices.Equal(requests, wantRequests) {
		t.Errorf("requests = %v, want %v", requests, wantRequests)
	}
}

func TestCleanupStaleSSHDFallsBackWhenProvidedKernelNotFound(t *testing.T) {
	tests := []struct {
		name            string
		existingKernels string
		createResponse  string
		freshKernelID   string
		wantRequests    []string
	}{
		{
			name:            "reuses existing kernel",
			existingKernels: `[{"id":"fresh-existing"}]`,
			freshKernelID:   "fresh-existing",
			wantRequests: []string{
				"GET /api/kernels/stale-kernel/channels",
				"GET /api/kernels",
				"GET /api/kernels/fresh-existing/channels",
			},
		},
		{
			name:            "creates kernel when none exist",
			existingKernels: `[]`,
			createResponse:  `{"id":"fresh-created"}`,
			freshKernelID:   "fresh-created",
			wantRequests: []string{
				"GET /api/kernels/stale-kernel/channels",
				"GET /api/kernels",
				"POST /api/kernels",
				"GET /api/kernels/fresh-created/channels",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const proxyToken = "proxy-token-fallback"
			var mu sync.Mutex
			var requests []string
			var freshQuery url.Values
			executeMsgCh := make(chan jupyterMessage, 1)

			upgrader := websocket.Upgrader{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests = append(requests, r.Method+" "+r.URL.Path)
				mu.Unlock()

				switch r.URL.Path {
				case "/api/kernels":
					switch r.Method {
					case http.MethodGet:
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, tc.existingKernels)
					case http.MethodPost:
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusCreated)
						_, _ = io.WriteString(w, tc.createResponse)
					default:
						http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
					}
				case "/api/kernels/stale-kernel/channels":
					http.NotFound(w, r)
				case "/api/kernels/" + tc.freshKernelID + "/channels":
					mu.Lock()
					freshQuery = r.URL.Query()
					mu.Unlock()
					ws, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer ws.Close()
					_, data, err := ws.ReadMessage()
					if err != nil {
						return
					}
					var msg jupyterMessage
					if err := json.Unmarshal(data, &msg); err != nil {
						return
					}
					executeMsgCh <- msg
					sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stdout", "text": "killed=9\n"})
					sendJupyterFrame(t, ws, msg.Header.MsgID, "status", map[string]any{"execution_state": "idle"})
					holdWebSocketOpen(ws)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, proxyToken, "stale-kernel")
			if err != nil {
				t.Fatalf("CleanupStaleSSHD: %v", err)
			}
			if out != "killed=9\n" {
				t.Fatalf("stdout = %q, want %q", out, "killed=9\n")
			}

			var gotSession string
			select {
			case msg := <-executeMsgCh:
				gotSession = msg.Header.Session
				if gotSession == "" {
					t.Error("execute_request header.session is empty")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not receive execute_request")
			}

			mu.Lock()
			defer mu.Unlock()
			if got := freshQuery.Get("session_id"); got == "" || got != gotSession {
				t.Errorf("fallback channels session_id = %q, want non-empty and equal to header.session %q", got, gotSession)
			}
			if !slices.Equal(requests, tc.wantRequests) {
				t.Errorf("requests = %v, want %v", requests, tc.wantRequests)
			}
		})
	}
}

func TestCleanupStaleSSHDBoundedTimeoutAbortsHungWebSocket(t *testing.T) {
	prev := cleanupTimeout
	cleanupTimeout = 120 * time.Millisecond
	defer func() { cleanupTimeout = prev }()

	upgrader := websocket.Upgrader{}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/kernels":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"kernel-hung"}]`)
		case "/api/kernels/kernel-hung/channels":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
			// Never send a response; the bounded cleanup timeout must abort.
			<-release
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(release)

	start := time.Now()
	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, "tok", "")
	elapsed := time.Since(start)
	if out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
	if err == nil {
		t.Fatal("expected bounded cleanup timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded in error chain, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("CleanupStaleSSHD took %v to honor bounded cleanup timeout", elapsed)
	}
}

func TestCleanupStaleSSHDKernelDeadAbortsPromptly(t *testing.T) {
	upgrader := websocket.Upgrader{}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/kernels":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"kernel-dying"}]`)
		case "/api/kernels/kernel-dying/channels":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg jupyterMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				return
			}
			sendJupyterFrame(t, ws, "", "status", map[string]any{"execution_state": "dead"})
			<-release
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(release)

	start := time.Now()
	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, "tok", "")
	elapsed := time.Since(start)
	if out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
	if err == nil {
		t.Fatal("expected kernel dead error, got nil")
	}
	if !strings.Contains(err.Error(), "dead") {
		t.Fatalf("error = %v, want mention of dead kernel", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("CleanupStaleSSHD took %v to abort after kernel death", elapsed)
	}
}

func TestCleanupStaleSSHDErrorBeforeIdleReturnsError(t *testing.T) {
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/kernels":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"kernel-error"}]`)
		case "/api/kernels/kernel-error/channels":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var msg jupyterMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				return
			}
			sendJupyterFrame(t, ws, msg.Header.MsgID, "stream", map[string]any{"name": "stdout", "text": "killed=1\n"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "error", map[string]any{"ename": "RuntimeError", "evalue": "boom"})
			sendJupyterFrame(t, ws, msg.Header.MsgID, "status", map[string]any{"execution_state": "idle"})
			holdWebSocketOpen(ws)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, "tok", "")
	if err == nil {
		t.Fatal("expected execution error, got nil")
	}
	if !strings.Contains(err.Error(), "RuntimeError") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error = %v, want ename/evalue", err)
	}
	if out != "killed=1\n" {
		t.Fatalf("stdout = %q, want %q", out, "killed=1\n")
	}
}

func TestCleanupStaleSSHDContextCancellation(t *testing.T) {
	upgrader := websocket.Upgrader{}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/kernels":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"kernel-hang"}]`)
		case "/api/kernels/kernel-hang/channels":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
			// Never send a response; the client must abort via ctx.
			<-release
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	out, err := CleanupStaleSSHD(ctx, server.Client(), nil, server.URL, "tok", "")
	elapsed := time.Since(start)
	if out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
	if err == nil {
		t.Fatal("expected context deadline error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded in error chain, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("CleanupStaleSSHD took %v to honor cancellation", elapsed)
	}
}

func TestCleanupStaleSSHDKernelAPIErrors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantKind ErrorKind
	}{
		{"401 unauthorized", http.StatusUnauthorized, ErrKindAuth},
		{"403 forbidden", http.StatusForbidden, ErrKindAuth},
		{"404 not found", http.StatusNotFound, ErrKindNotFound},
		{"502 bad gateway", http.StatusBadGateway, ErrKindBadGateway},
		{"500 server error", http.StatusInternalServerError, ErrKindNetwork},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "kernel api failure")
			}))
			defer server.Close()

			out, err := CleanupStaleSSHD(context.Background(), server.Client(), nil, server.URL, "tok", "")
			if out != "" {
				t.Fatalf("stdout = %q, want empty", out)
			}
			var ce *ColabError
			if !errors.As(err, &ce) {
				t.Fatalf("expected *ColabError, got %T: %v", err, err)
			}
			if ce.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", ce.Kind, tc.wantKind)
			}
			if ce.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", ce.StatusCode, tc.status)
			}
		})
	}
}
