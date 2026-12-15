package regfishapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// API permissions that at least one v1 operation requires. A key created before
// RBAC (TokenInfo.Permissions == nil) holds all of them.
//
// The RBAC vocabulary is larger than this (it also covers email, WordPress,
// SEO, hosting writes and the account/billing/team/security surfaces), but no
// operation in this API needs any of those, so they are deliberately not
// exported: asking for one in Client.CheckPermissions would fail a deployment
// over a permission that could never have caused a denial here.
const (
	PermissionDomainRead  = "domain:read"
	PermissionDomainWrite = "domain:write"
	PermissionDNSRead     = "dns:read"
	PermissionDNSWrite    = "dns:write"
	PermissionTLSRead     = "tls:read"
	PermissionTLSWrite    = "tls:write"
	PermissionHostingRead = "hosting:read"
)

// TokenInfo describes the API key a request authenticated with.
//
// The three kinds of key it can describe (legacy, RBAC and capability-scoped)
// are distinguished by Kind. Do not read Permissions directly without
// consulting it: a nil slice and an empty slice mean opposite things, and a
// capability-scoped key has no permission list at all.
type TokenInfo struct {
	// KeyID is the public key id (the HASH part of the token).
	KeyID string `json:"key_id"`
	// TokenL4 holds the last 4 characters of the token, used as display id.
	TokenL4 string `json:"token_l4"`
	// Permissions is nil for legacy keys with full access, and an empty
	// non-nil slice for an RBAC key that was granted nothing. The distinction
	// is load-bearing; see Kind.
	Permissions []string `json:"permissions"`
	// Scope marks a special-purpose platform credential restricted to a fixed
	// set of operations, e.g. ScopeACMEDNSChallenge. It is nil for ordinary
	// customer keys.
	Scope *string `json:"scope"`
	// CustomerID is the regfish user id the key is scoped to.
	CustomerID int `json:"customer_id"`
	// TokenKind is TokenKindAPIKey for a regfish API key and TokenKindOAuth
	// for an access token of the regfish authorization server. It is empty
	// when the API predates version 1.12.0.
	TokenKind string `json:"token_kind"`
	// Audience is the resource an OAuth token was issued for (RFC 8707), and
	// nil for API keys. A resource server that accepts regfish OAuth tokens
	// must check that it names itself and reject tokens minted for anything
	// else.
	Audience *string `json:"audience"`
}

// Values of TokenInfo.TokenKind.
const (
	TokenKindAPIKey = "api_key"
	TokenKindOAuth  = "oauth"
)

// Errors ParseTokenInfo (and therefore GetTokenInfo) can return for a
// payload it will not interpret. Match them with errors.Is rather than on the
// message text.
var (
	// ErrTokenInfoIncomplete means the payload omitted the permissions member,
	// which cannot be told apart from an explicit null and would read as a
	// legacy key with full access.
	ErrTokenInfoIncomplete = errors.New("regfish: token info omitted the permissions field")
	// ErrTokenInfoMalformed means the payload was empty or not valid token
	// metadata.
	ErrTokenInfoMalformed = errors.New("regfish: malformed token info")
)

// ParseTokenInfo decodes a /meta/token payload.
//
// Prefer it over a plain json.Unmarshal whenever you rehydrate cached token
// metadata: encoding/json leaves a field untouched when its member is absent,
// so a payload that lost its "permissions" member would decode to a nil slice
// and read as a legacy key with full access. ParseTokenInfo rejects that
// instead, because an absent list and an explicit null mean opposite things.
//
// TokenInfo itself deliberately has no UnmarshalJSON method: a promoted one
// would silently swallow the sibling fields of any struct that embeds it.
func ParseTokenInfo(data []byte) (TokenInfo, error) {
	var info TokenInfo
	if len(data) == 0 {
		return TokenInfo{}, fmt.Errorf("%w: empty payload", ErrTokenInfoMalformed)
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return TokenInfo{}, fmt.Errorf("%w: %w", ErrTokenInfoMalformed, err)
	}

	// Decoding into a map is what separates an absent member from an explicit
	// null: unmarshalling into a *json.RawMessage field would leave the pointer
	// nil for both.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return TokenInfo{}, fmt.Errorf("%w: %w", ErrTokenInfoMalformed, err)
	}
	if _, ok := fields["permissions"]; !ok {
		return TokenInfo{}, fmt.Errorf(
			"%w; refusing to read the key as a legacy full-access key", ErrTokenInfoIncomplete)
	}

	return info, nil
}

// HasPermission reports whether the key may use the given permission. Legacy
// keys without a permission list are treated as having full access.
//
// Note that HasPermission ignores Scope: a capability-scoped platform
// credential such as an ACME DNS-01 key has no permission list, so
// HasPermission reports true for every permission while the API refuses all but
// a handful of operations. It also reports true for a zero TokenInfo.
//
// Deprecated: use Permits, which distinguishes both cases.
func (t TokenInfo) HasPermission(permission string) bool {
	if t.Permissions == nil {
		return true
	}
	for _, p := range t.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

// GetTokenInfo returns metadata about the API key in use: its public key id,
// the granted permissions, the capability scope and the customer it is scoped
// to.
//
// Every valid key may call this, including capability-scoped ones, so it is a
// safe startup probe. It returns an error if the response omits the permission
// list entirely, because an absent list cannot be told apart from an explicit
// null, which would silently read as a legacy key with full access.
func (c *Client) GetTokenInfo(ctx context.Context) (TokenInfo, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, "GET", "/meta/token", nil, &raw); err != nil {
		return TokenInfo{}, err
	}
	return ParseTokenInfo(raw)
}

// DownloadOpenAPISpec downloads the current OpenAPI specification as YAML.
// Every customer key may call it; an ACME credential may not.
func (c *Client) DownloadOpenAPISpec(ctx context.Context) ([]byte, error) {
	res, err := c.doRaw(ctx, "GET", "/openapi.yaml", nil, nil)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}
