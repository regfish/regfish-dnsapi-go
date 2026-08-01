// Package regfishapi is a Go client for the regfish DNS & TLS API (v1).
//
// The API is documented at https://regfish.de/docs; the machine readable
// contract can be fetched with Client.DownloadOpenAPISpec.
//
// All API calls authenticate with an API key ("x-api-key" header) that is
// created in the regfish dash under Account > Security > API keys.
package regfishapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the API endpoint used when no other base URL is
// configured. https://api.regfish.com serves the same API and is the endpoint
// listed in the OpenAPI specification; either can be selected with
// WithBaseURL.
const DefaultBaseURL = "https://api.regfish.de"

// DefaultUserAgent identifies this client to the API.
const DefaultUserAgent = "regfish-dnsapi-go"

// Client struct holds the API client configuration
// including the base URL and the API key for authentication.
type Client struct {
	BaseURL string
	APIKey  string
	Client  *http.Client

	userAgent string
}

// Option customizes a Client created by NewClient.
type Option func(*Client)

// WithBaseURL overrides the API endpoint, e.g. "https://api.regfish.com".
func WithBaseURL(baseURL string) Option {
	return func(c *Client) { c.BaseURL = strings.TrimRight(baseURL, "/") }
}

// WithHTTPClient sets the underlying HTTP client, for example to configure a
// custom transport, proxy or timeout.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.Client = hc
		}
	}
}

// WithUserAgent overrides the User-Agent header sent with every request.
func WithUserAgent(ua string) Option {
	return func(c *Client) { c.userAgent = ua }
}

// NewClient creates a new instance of the Regfish API client.
func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		BaseURL:   DefaultBaseURL,
		APIKey:    apiKey,
		Client:    &http.Client{Timeout: 30 * time.Second},
		userAgent: DefaultUserAgent,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// APIError is returned for every request the API did not answer successfully.
// It carries the transport status code as well as the "code", "error" and
// "message" fields of the API's error envelope, so callers can distinguish
// e.g. a duplicate record from a zone constraint violation.
type APIError struct {
	// StatusCode is the HTTP status code of the response.
	StatusCode int
	// Code is the regfish error code (see the Code* constants). It is 0 when
	// the response carried no code.
	Code int
	// Message is the human readable "message" field, if any.
	Message string
	// Detail is the human readable "error" field, if any.
	Detail string
	// Body is the raw response body, useful when the error was not a JSON
	// envelope (e.g. a proxy error page).
	Body []byte
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "regfish: request failed with status code %d", e.StatusCode)
	if e.Code != 0 {
		fmt.Fprintf(&b, " (code %d)", e.Code)
	}
	switch {
	case e.Detail != "" && e.Message != "":
		fmt.Fprintf(&b, ": %s: %s", e.Message, e.Detail)
	case e.Detail != "":
		fmt.Fprintf(&b, ": %s", e.Detail)
	case e.Message != "":
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	return b.String()
}

// regfish API error codes, mirroring server/api/errors.ts.
const (
	CodeSuccess = 0
	CodeFailed  = 1

	// Domains
	CodeDomainNotFound             = 18001
	CodeDomainGuardBlocked         = 18002
	CodeNameserverChangeNotAllowed = 18003
	CodeNameserverRateLimited      = 18004
	CodeAuthinfoUnavailable        = 18005
	CodeVanitySetNotFound          = 18006
	CodeAuthinfoRateLimited        = 18007

	// Hosting
	CodeHostingPackageNotFound = 19001

	// Zones
	CodeZoneNotFound = 13001

	// Schema
	CodeSchemaValidationFailed = 14001

	// Resource records
	CodeResourceRecordNotFound      = 15001
	CodeResourceRecordOutsideOfZone = 15002
	CodeResourceRecordAlreadyExists = 15003
	CodeResourceRecordNotAllowed    = 15004

	// DNSSEC
	CodeDNSSECDomainNotFound     = 17001
	CodeDNSSECUnsupported        = 17002
	CodeDNSSECInvalidMode        = 17003
	CodeDNSSECInvalidRecordSet   = 17004
	CodeDNSSECJobPending         = 17005
	CodeDNSSECRegistryError      = 17006
	CodeDNSSECVerificationFailed = 17007
	CodeDNSSECForbiddenForState  = 17008

	// TLS
	CodeTLSCertificateNotFound         = 16001
	CodeTLSCertificateInvalidState     = 16002
	CodeTLSCertificateProviderError    = 16003
	CodeTLSCertificateUnknownProduct   = 16004
	CodeTLSCertificateInvalidCSR       = 16005
	CodeTLSCertificateDownloadNotReady = 16006
	CodeTLSOrganizationNotFound        = 16007
)

// ErrorCode returns the regfish error code of err, or 0 if err is not an
// *APIError.
func ErrorCode(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	return 0
}

// StatusCode returns the HTTP status code of err, or 0 if err is not an
// *APIError.
func StatusCode(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode
	}
	return 0
}

// IsNotFound reports whether err is an *APIError with HTTP status 404.
func IsNotFound(err error) bool { return StatusCode(err) == http.StatusNotFound }

// IsUnauthorized reports whether err is an *APIError with HTTP status 401.
func IsUnauthorized(err error) bool { return StatusCode(err) == http.StatusUnauthorized }

// IsForbidden reports whether err is an *APIError with HTTP status 403. The
// API answers 403 when an API key lacks the permission required for the
// operation, or when the Domain-Guardian blocked the change.
func IsForbidden(err error) bool { return StatusCode(err) == http.StatusForbidden }

// IsRateLimited reports whether err is an *APIError with HTTP status 429.
func IsRateLimited(err error) bool { return StatusCode(err) == http.StatusTooManyRequests }

// envelope is the response envelope every JSON endpoint of the API wraps its
// payload in.
type envelope struct {
	Success  bool            `json:"success"`
	Code     int             `json:"code"`
	Message  string          `json:"message"`
	Error    string          `json:"error"`
	Response json.RawMessage `json:"response"`
}

// rawResponse is the result of a non-enveloped endpoint such as the zone
// export or a certificate download.
type rawResponse struct {
	Body        []byte
	ContentType string
	Filename    string
}

// Request helper for making HTTP requests.
//
// Deprecated: use RequestContext so the call can be cancelled.
func (c *Client) Request(method, endpoint string, body interface{}, headers map[string]string) ([]byte, error) {
	return c.RequestContext(context.Background(), method, endpoint, body, headers)
}

// RequestContext performs a raw request against the API and returns the
// response body. Non-2xx responses are returned as *APIError.
func (c *Client) RequestContext(ctx context.Context, method, endpoint string, body interface{}, headers map[string]string) ([]byte, error) {
	res, err := c.doRaw(ctx, method, endpoint, body, headers)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

func (c *Client) doRaw(ctx context.Context, method, endpoint string, body interface{}, headers map[string]string) (*rawResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	baseURL := c.BaseURL
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	fullURL := strings.TrimRight(baseURL, "/") + endpoint

	// Marshal body if provided
	var reqBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal body: %w", err)
		}
		reqBody = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("x-api-key", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	httpClient := c.Client
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, newAPIError(resp.StatusCode, respBody)
	}

	return &rawResponse{
		Body:        respBody,
		ContentType: resp.Header.Get("Content-Type"),
		Filename:    filenameFromContentDisposition(resp.Header.Get("Content-Disposition")),
	}, nil
}

// doJSON performs a request and unmarshals the "response" member of the API
// envelope into out. out may be nil for endpoints without a payload.
func (c *Client) doJSON(ctx context.Context, method, endpoint string, body, out interface{}) error {
	res, err := c.doRaw(ctx, method, endpoint, body, nil)
	if err != nil {
		return err
	}

	var env envelope
	if err := json.Unmarshal(res.Body, &env); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}

	// The API answers with an error envelope and a matching status code, but a
	// success flag of false is authoritative either way.
	if !env.Success {
		return &APIError{
			StatusCode: http.StatusOK,
			Code:       env.Code,
			Message:    env.Message,
			Detail:     env.Error,
			Body:       res.Body,
		}
	}

	if out == nil || len(env.Response) == 0 || string(env.Response) == "null" {
		return nil
	}

	if err := json.Unmarshal(env.Response, out); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}
	return nil
}

func newAPIError(status int, body []byte) *APIError {
	apiErr := &APIError{StatusCode: status, Body: body}
	var env envelope
	if err := json.Unmarshal(body, &env); err == nil {
		apiErr.Code = env.Code
		apiErr.Message = env.Message
		apiErr.Detail = env.Error
	}
	return apiErr
}

func filenameFromContentDisposition(cd string) string {
	if cd == "" {
		return ""
	}
	for _, part := range strings.Split(cd, ";") {
		part = strings.TrimSpace(part)
		if name, ok := strings.CutPrefix(part, "filename="); ok {
			return strings.Trim(name, `"`)
		}
	}
	return ""
}

// pathSegment escapes a value for safe interpolation into a URL path.
func pathSegment(v string) string { return url.PathEscape(v) }

func itoa(v int) string { return strconv.Itoa(v) }

func joinComma(values []string) string { return strings.Join(values, ",") }
