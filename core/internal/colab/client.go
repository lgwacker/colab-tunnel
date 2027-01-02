package colab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ErrorKind classifies typed Colab failures.
type ErrorKind string

const (
	ErrKindConflict429 ErrorKind = "conflict_429"
	ErrKindAuth        ErrorKind = "auth_error"
	ErrKindNotFound    ErrorKind = "not_found"
	ErrKindBadGateway  ErrorKind = "bad_gateway"
	ErrKindPolicy      ErrorKind = "cpu_policy_violation"
	ErrKindNetwork     ErrorKind = "network_error"
)

// ColabError is the typed error returned across the colab package.
type ColabError struct {
	Kind       ErrorKind
	StatusCode int
	Message    string
	Limit      int
	Err        error
}

func (e *ColabError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.StatusCode != 0 {
		return fmt.Sprintf("%s (HTTP %d)", e.Kind, e.StatusCode)
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Kind, e.Err)
	}
	return string(e.Kind)
}

func (e *ColabError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsConflict429 reports whether err represents an HTTP 429 SSH session conflict.
func IsConflict429(err error) bool {
	var ce *ColabError
	return errors.As(err, &ce) && ce.Kind == ErrKindConflict429
}

// RuntimeProxyInfo is the runtime proxy credential block returned by Colab.
type RuntimeProxyInfo struct {
	Token                 string `json:"token"`
	TokenExpiresInSeconds int    `json:"tokenExpiresInSeconds"`
	URL                   string `json:"url"`
}

// Assignment is a single entry from the read-only assignments listing.
type Assignment struct {
	Accelerator      string           `json:"accelerator"`
	Endpoint         string           `json:"endpoint"`
	Variant          int              `json:"variant"`
	MachineShape     int              `json:"machineShape"`
	RuntimeProxyInfo RuntimeProxyInfo `json:"runtimeProxyInfo"`
}

// Client talks to the read-only Colab tunnel assignments API.
type Client struct {
	httpClient  *http.Client
	colabDomain string
}

// NewClient creates a Colab API client. Empty colabDomain defaults to
// DefaultColabDomain and a nil httpClient defaults to http.DefaultClient.
func NewClient(httpClient *http.Client, colabDomain string) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	domain := strings.TrimSpace(colabDomain)
	if domain == "" {
		domain = DefaultColabDomain
	}
	domain = strings.TrimRight(domain, "/")
	return &Client{
		httpClient:  httpClient,
		colabDomain: domain,
	}
}

// ListAssignments fetches the existing tunnel assignments. It only performs a
// read-only GET /tun/m/assignments?authuser=0 request; it never creates,
// assigns, or stops runtimes.
func (c *Client) ListAssignments(ctx context.Context, accessToken string) ([]Assignment, error) {
	if c == nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: "colab client is nil",
		}
	}
	httpClient := c.httpClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	domain := c.colabDomain
	if domain == "" {
		domain = DefaultColabDomain
	}
	endpoint := strings.TrimRight(domain, "/") + "/tun/m/assignments?authuser=0"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("build assignments request: %v", err),
			Err:     err,
		}
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Colab-Client-Agent", ClientAgentValue)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, &ColabError{
			Kind:    ErrKindNetwork,
			Message: fmt.Sprintf("list assignments request failed: %v", err),
			Err:     err,
		}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, &ColabError{
			Kind:       ErrKindNetwork,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("read assignments response: %v", err),
			Err:        err,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, classifyHTTPStatus(resp.StatusCode, body)
	}

	payload := bytes.TrimPrefix(body, []byte(XSSIPrefix))
	var parsed struct {
		Assignments []Assignment `json:"assignments"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return nil, &ColabError{
			Kind:       ErrKindBadGateway,
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("decode assignments response: %v", err),
			Err:        err,
		}
	}
	if parsed.Assignments == nil {
		return []Assignment{}, nil
	}
	return parsed.Assignments, nil
}

// ValidateCPUOnly rejects any assignment that is not a default-variant,
// accelerator-free (CPU-only) runtime.
func ValidateCPUOnly(a Assignment) error {
	if a.Variant != 0 || strings.ToUpper(strings.TrimSpace(a.Accelerator)) != "NONE" {
		return &ColabError{
			Kind: ErrKindPolicy,
			Message: fmt.Sprintf(
				"assignment %q is not CPU-only (variant=%d, accelerator=%q)",
				a.Endpoint, a.Variant, a.Accelerator,
			),
		}
	}
	return nil
}

// FindCPUAssignment locates and validates a CPU-only assignment. When
// preferredEndpoint is set, only that endpoint is considered; otherwise the
// first CPU-only assignment is returned.
func FindCPUAssignment(assignments []Assignment, preferredEndpoint string) (*Assignment, error) {
	if preferredEndpoint != "" {
		for i := range assignments {
			if assignments[i].Endpoint != preferredEndpoint {
				continue
			}
			chosen := assignments[i]
			if err := ValidateCPUOnly(chosen); err != nil {
				return nil, err
			}
			return &chosen, nil
		}
		return nil, &ColabError{
			Kind:    ErrKindNotFound,
			Message: fmt.Sprintf("no assignment found for endpoint %q", preferredEndpoint),
		}
	}

	if len(assignments) == 0 {
		return nil, &ColabError{
			Kind:    ErrKindNotFound,
			Message: "no Colab assignments available",
		}
	}

	var lastErr error
	for i := range assignments {
		if err := ValidateCPUOnly(assignments[i]); err != nil {
			lastErr = err
			continue
		}
		chosen := assignments[i]
		return &chosen, nil
	}
	return nil, &ColabError{
		Kind:    ErrKindPolicy,
		Message: "no CPU-only assignment available",
		Err:     lastErr,
	}
}

func bodySnippet(body []byte) string {
	if len(body) > 4096 {
		body = body[:4096]
	}
	s := strings.TrimSpace(string(body))
	runes := []rune(s)
	if len(runes) > 200 {
		return string(runes[:200]) + "..."
	}
	return s
}

func withSnippet(base, snippet string) string {
	if snippet == "" {
		return base
	}
	return base + ": " + snippet
}

func classifyHTTPStatus(status int, body []byte) *ColabError {
	snippet := bodySnippet(body)
	switch status {
	case http.StatusTooManyRequests:
		limit := parseConflictLimit(body)
		var msg string
		switch {
		case limit > 0:
			msg = fmt.Sprintf("SSH session limit reached (HTTP 429): %d SSH sessions already active", limit)
		case snippet != "":
			msg = fmt.Sprintf("SSH session conflict (HTTP 429): %s", snippet)
		default:
			msg = "already-active SSH session (HTTP 429)"
		}
		return &ColabError{
			Kind:       ErrKindConflict429,
			StatusCode: status,
			Message:    msg,
			Limit:      limit,
		}
	case http.StatusUnauthorized:
		return &ColabError{
			Kind:       ErrKindAuth,
			StatusCode: status,
			Message:    withSnippet("authentication failed (HTTP 401)", snippet),
		}
	case http.StatusForbidden:
		return &ColabError{
			Kind:       ErrKindAuth,
			StatusCode: status,
			Message:    withSnippet("request forbidden (HTTP 403)", snippet),
		}
	case http.StatusNotFound:
		return &ColabError{
			Kind:       ErrKindNotFound,
			StatusCode: status,
			Message:    withSnippet("endpoint not found (HTTP 404)", snippet),
		}
	case http.StatusBadGateway:
		return &ColabError{
			Kind:       ErrKindBadGateway,
			StatusCode: status,
			Message:    withSnippet("bad gateway (HTTP 502)", snippet),
		}
	default:
		return &ColabError{
			Kind:       ErrKindNetwork,
			StatusCode: status,
			Message:    withSnippet(fmt.Sprintf("unexpected HTTP status (HTTP %d)", status), snippet),
		}
	}
}

func parseConflictLimit(body []byte) int {
	var payload struct {
		Error string `json:"error"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return 0
	}
	if payload.Error != "already-active-session" || payload.Limit <= 0 {
		return 0
	}
	return payload.Limit
}
