// Package regfishapi is a Go client for the regfish DNS & TLS API (v1).
//
// The API is documented at https://docs.regfish.com; the machine readable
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
	"mime"
	"net/http"
	"net/url"
	"path"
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

// maxResponseBytes caps how much of a response body is read. The largest
// legitimate answers (a zone export, a record list, a certificate chain) stay
// far below it; the cap keeps a misbehaving endpoint from exhausting memory.
// It is a variable so that tests can lower it.
var maxResponseBytes int64 = 32 << 20

// ErrIncompleteResponse is returned when the API reports success but the
// response does not carry the object the operation promises, for example a
// created record without its ID. Callers must not treat such an answer as a
// record: its empty fields would read as "match anything" further down.
var ErrIncompleteResponse = errors.New("regfish: successful response carried no usable object")

// ErrResponseTooLarge is returned when a response body exceeds the size this
// client is willing to read.
var ErrResponseTooLarge = errors.New("regfish: response body too large")

// ErrInvalidEndpoint is returned by RequestContext for an endpoint that does
// not start with "/". The endpoint is appended to the base URL as it is, so
// "@other.example/x" would turn the host of the request into other.example and
// send the API key there.
var ErrInvalidEndpoint = errors.New("regfish: endpoint must start with \"/\"")

// defaultHTTPClient serves a Client that was not created by NewClient and has
// no HTTP client of its own. It carries the same timeout NewClient sets, so a
// zero Client never waits forever.
var defaultHTTPClient = &http.Client{Timeout: 60 * time.Second}

// refuseRedirect is the redirect policy applied to every HTTP client that does
// not bring its own. The API never redirects. Following one would hand the
// "x-api-key" header to whatever host the redirect names, because net/http
// only strips the standard credential headers on a cross-host redirect.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Client struct holds the API client configuration
// including the base URL and the API key for authentication.
//
// A Client is safe for concurrent use. Do not change its fields once it is in
// use. Printing a Client with the fmt verbs shows the key only as its last
// four characters.
type Client struct {
	BaseURL string
	APIKey  string
	Client  *http.Client

	userAgent string
}

// String describes the client without disclosing its API key.
func (c Client) String() string {
	return fmt.Sprintf("regfishapi.Client{BaseURL: %q, APIKey: %q}", c.BaseURL, redactKey(c.APIKey))
}

// GoString is used by %#v; it hides the API key as String does.
func (c Client) GoString() string { return c.String() }

// redactKey keeps the last four characters of a key, the part the dash shows
// to identify it.
func redactKey(key string) string {
	if len(key) <= 4 {
		if key == "" {
			return ""
		}
		return "****"
	}
	return "****" + key[len(key)-4:]
}

// Option customizes a Client created by NewClient.
type Option func(*Client)

// WithBaseURL overrides the API endpoint, e.g. "https://api.regfish.com".
func WithBaseURL(baseURL string) Option {
	return func(c *Client) { c.BaseURL = strings.TrimRight(baseURL, "/") }
}

// WithHTTPClient sets the underlying HTTP client, for example to configure a
// custom transport, proxy or timeout.
//
// Redirects are not followed unless the given client sets CheckRedirect
// itself: a client without a redirect policy of its own gets the one of this
// package, which refuses them so that the API key never travels to another
// host.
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
		BaseURL: DefaultBaseURL,
		APIKey:  apiKey,
		// The v0 client had no timeout at all, which lets a stalled connection
		// hang forever. 60s rather than the usual 30s because several
		// operations fan out to upstream providers: listing certificates
		// queries the CA once per certificate, and the authinfo and DNSSEC
		// endpoints wait on registry round trips. Use WithHTTPClient for full
		// control.
		Client:    &http.Client{Timeout: 60 * time.Second},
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
	// Header holds the response headers, for example Retry-After; see
	// RetryAfter.
	Header http.Header
}

// RetryAfter returns how long the API asked the caller to wait before the next
// attempt, taken from the Retry-After header, and reports whether it sent one.
// The API sends it with the HTTP 429 of its throttle on failed sign-ins; the
// daily budgets carry none.
func (e *APIError) RetryAfter() (time.Duration, bool) {
	if e == nil || e.Header == nil {
		return 0, false
	}
	value := strings.TrimSpace(e.Header.Get("Retry-After"))
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second, true
	}
	if at, err := http.ParseTime(value); err == nil {
		wait := time.Until(at)
		if wait < 0 {
			wait = 0
		}
		return wait, true
	}
	return 0, false
}

// RetryAfter returns the wait the API asked for with err, if err is an
// *APIError that carries a Retry-After header.
func RetryAfter(err error) (time.Duration, bool) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return 0, false
	}
	return apiErr.RetryAfter()
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "regfish: request failed with status code %d", e.StatusCode)
	if e.Code != 0 {
		fmt.Fprintf(&b, " (code %d)", e.Code)
	}
	if reason := e.Reason(); reason != "" {
		fmt.Fprintf(&b, ": %s", reason)
	}
	return b.String()
}

// regfish API error codes, as of API version 1.12.0.
const (
	CodeSuccess = 0
	CodeFailed  = 1

	// Domains
	CodeDomainNotFound                = 18001
	CodeDomainGuardBlocked            = 18002
	CodeNameserverChangeNotAllowed    = 18003
	CodeNameserverRateLimited         = 18004
	CodeAuthinfoUnavailable           = 18005
	CodeVanitySetNotFound             = 18006
	CodeAuthinfoRateLimited           = 18007
	CodeDomainNameInvalid             = 18008
	CodeDomainAvailabilityUnavailable = 18009
	CodeDomainAvailabilityRateLimited = 18010
	CodeDNSReturnNotPossible          = 18011
	CodeDNSReturnRateLimited          = 18012
	CodeCloudflareImportRejected      = 18013
	CodeCloudflareImportUpstream      = 18014

	// Hosting
	CodeHostingPackageNotFound = 19001

	// Help assistant
	CodeAssistantRateLimited = 20001
	CodeAssistantBusy        = 20002
	CodeAssistantUnavailable = 20003
	CodeAssistantForbidden   = 20004

	// CodeCustomerAccountLocked means the account is locked: write requests
	// are refused, reads still work. Only regfish support can lift it.
	CodeCustomerAccountLocked = 21001

	// Prepared orders
	CodeOrderNothingOrderable   = 22001
	CodeOrderPrepareRateLimited = 22002

	// Zones
	CodeZoneNotFound = 13001

	// Schema
	CodeSchemaValidationFailed = 14001

	// Resource records
	CodeResourceRecordNotFound      = 15001
	CodeResourceRecordOutsideOfZone = 15002
	CodeResourceRecordAlreadyExists = 15003
	CodeResourceRecordNotAllowed    = 15004

	// DNSSEC. The API currently does not send CodeDNSSECInvalidMode (an
	// invalid mode fails schema validation) nor CodeDNSSECJobPending (a job in
	// progress is reported as CodeDNSSECForbiddenForState).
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
	CodeTLSCertificateNameInvalid      = 16008
	CodeTLSCertificateProductLimit     = 16009
	CodeTLSCertificateCSRNameMismatch  = 16010
	// CodeTLSCertificateRateLimited is the daily budget of certificate
	// orders. API version 1.12.0 sends it, like 16008 to 16010, with HTTP 500
	// instead of 429 and 400; DenialOf and IsRetryable go by the code.
	CodeTLSCertificateRateLimited = 16011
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
//
// The API renders a reference to another customer's domain, record or zone as
// not-found rather than forbidden, deliberately, so that it cannot be used to
// probe for the existence of other tenants' objects. A 404 therefore means
// "not found, or not reachable with this key"; never assert from it that the
// object does not exist.
func IsNotFound(err error) bool { return StatusCode(err) == http.StatusNotFound }

// IsUnauthorized reports whether err is an *APIError with HTTP status 401. The
// API answers 401 for an absent, malformed, unknown or deactivated key alike,
// and does not distinguish the four.
func IsUnauthorized(err error) bool { return StatusCode(err) == http.StatusUnauthorized }

// IsForbidden reports whether err is an *APIError with HTTP status 403.
//
// It is a transport-level predicate. Prefer IsPermissionDenied, which is true
// for the authorization denials specifically, and IsDomainGuardianBlocked,
// which also catches the guardian block the API serves as HTTP 500.
func IsForbidden(err error) bool { return StatusCode(err) == http.StatusForbidden }

// IsRateLimited reports whether err is an *APIError with HTTP status 429.
//
// Several limits share the status. The nameserver-change, auth-code and
// certificate-order budgets reset on the UTC calendar day and carry their own
// Code; the throttle on failed sign-ins sends a Retry-After header (see
// RetryAfter); the ACME limiter counts per minute and per day with CodeFailed.
// The certificate-order budget arrives as HTTP 500 in API version 1.12.0, so
// IsRateLimited misses it; DenialOf recognises it by its code.
func IsRateLimited(err error) bool { return StatusCode(err) == http.StatusTooManyRequests }

// dailyBudgetCodes are the limits that reset on the UTC calendar day. A retry
// within seconds cannot clear them.
var dailyBudgetCodes = map[int]bool{
	CodeNameserverRateLimited:     true,
	CodeAuthinfoRateLimited:       true,
	CodeTLSCertificateRateLimited: true,
}

// IsRetryable reports whether err is a transient failure that the same request
// may overcome when it is sent again after a pause: a transport error that got
// no answer, a 429 that is not a daily budget, or an HTTP 500, 502, 503 or 504
// that is not a Domain-Guardian block. Every other answer, every 4xx included,
// is a decision about the request, and repeating it changes nothing.
//
// IsRetryable does not say that repeating the request is safe. A create or an
// order whose answer was lost may have taken effect: a repeated AddRecord then
// fails with CodeResourceRecordAlreadyExists, a repeated CreateCertificate
// places and bills a second order. See the notes on those methods.
func IsRetryable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		// Only a failed round trip is worth repeating, not a refused
		// endpoint, an oversized or incomplete answer or a decoding error.
		var urlErr *url.Error
		return errors.As(err, &urlErr)
	}
	if dailyBudgetCodes[apiErr.Code] {
		return false
	}
	switch DenialOf(err) {
	case DenialNone, DenialQuota:
	default:
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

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
	Header      http.Header
}

// Request helper for making HTTP requests.
//
// Deprecated: use RequestContext so the call can be cancelled.
func (c *Client) Request(method, endpoint string, body interface{}, headers map[string]string) ([]byte, error) {
	return c.RequestContext(context.Background(), method, endpoint, body, headers)
}

// RequestContext performs a raw request against the API and returns the
// response body. Non-2xx responses are returned as *APIError.
//
// endpoint is the path below the base URL and must start with "/"; anything
// else fails with ErrInvalidEndpoint. It is used as given, so escape values
// taken from elsewhere, for example with url.PathEscape. Unlike the typed
// methods, RequestContext returns a body with "success": false as it is,
// without turning it into an error.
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
	if !strings.HasPrefix(endpoint, "/") {
		return nil, fmt.Errorf("%w: %q", ErrInvalidEndpoint, endpoint)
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
	userAgent := c.userAgent
	if userAgent == "" {
		userAgent = DefaultUserAgent
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}
	defer resp.Body.Close()

	// Read one byte past the cap to tell "exactly at the cap" from "larger".
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	if int64(len(respBody)) > maxResponseBytes {
		return nil, fmt.Errorf("%s %s: %w", method, endpoint, ErrResponseTooLarge)
	}

	// A redirect that was not followed arrives here as a 3xx response. It is
	// an error like any other unexpected status, never a result.
	if resp.StatusCode >= 300 {
		return nil, newAPIError(resp.StatusCode, respBody, resp.Header)
	}

	return &rawResponse{
		Body:        respBody,
		ContentType: resp.Header.Get("Content-Type"),
		Filename:    filenameFromContentDisposition(resp.Header.Get("Content-Disposition")),
		Header:      resp.Header,
	}, nil
}

// httpClient returns the HTTP client for one request. A client without a
// redirect policy of its own is copied and given refuseRedirect; the copy
// shares transport, cookie jar and timeout with the original.
func (c *Client) httpClient() *http.Client {
	base := c.Client
	if base == nil {
		base = defaultHTTPClient
	}
	if base.CheckRedirect != nil {
		return base
	}
	guarded := *base
	guarded.CheckRedirect = refuseRedirect
	return &guarded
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
			Header:     res.Header,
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

func newAPIError(status int, body []byte, header http.Header) *APIError {
	apiErr := &APIError{StatusCode: status, Body: body, Header: header}
	var env envelope
	if err := json.Unmarshal(body, &env); err == nil {
		apiErr.Code = env.Code
		apiErr.Message = env.Message
		apiErr.Detail = env.Error
	}
	return apiErr
}

// filenameFromContentDisposition returns the file name a Content-Disposition
// header suggests, reduced to its last path element. A name that is empty, a
// directory reference or contains a control character comes back as "", so
// the result can be used as a file name without further checks.
func filenameFromContentDisposition(cd string) string {
	if cd == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(cd)
	if err != nil {
		return ""
	}
	name := path.Base(strings.ReplaceAll(params["filename"], `\`, "/"))
	switch name {
	case "", ".", "..", "/":
		return ""
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return name
}

// pathSegment escapes a value for safe interpolation into a URL path.
func pathSegment(v string) string { return url.PathEscape(v) }

func itoa(v int) string { return strconv.Itoa(v) }

func joinComma(values []string) string { return strings.Join(values, ",") }
