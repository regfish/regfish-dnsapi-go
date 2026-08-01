package regfishapi

import "context"

// API permissions that can be granted to an API key. A key created before
// RBAC (TokenInfo.Permissions == nil) has full access.
const (
	PermissionDomainRead    = "domain:read"
	PermissionDomainWrite   = "domain:write"
	PermissionDNSRead       = "dns:read"
	PermissionDNSWrite      = "dns:write"
	PermissionTLSRead       = "tls:read"
	PermissionTLSWrite      = "tls:write"
	PermissionHostingRead   = "hosting:read"
	PermissionHostingWrite  = "hosting:write"
	PermissionEmailRead     = "email:read"
	PermissionEmailWrite    = "email:write"
	PermissionWordpressRead = "wordpress:read"
	PermissionSEORead       = "seo:read"
)

// TokenInfo describes the API key a request authenticated with.
type TokenInfo struct {
	// KeyID is the public key id (the HASH part of the token).
	KeyID string `json:"key_id"`
	// TokenL4 holds the last 4 characters of the token, used as display id.
	TokenL4 string `json:"token_l4"`
	// Permissions is nil for legacy keys with full access.
	Permissions []string `json:"permissions"`
	// Scope marks a special-purpose platform credential restricted to a fixed
	// set of operations, e.g. "acme-dns-challenge". It is nil for ordinary
	// customer keys.
	Scope *string `json:"scope"`
	// CustomerID is the regfish user id the key is scoped to.
	CustomerID int `json:"customer_id"`
}

// HasPermission reports whether the key may use the given permission. Legacy
// keys without a permission list are treated as having full access.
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
// the granted permissions and the customer it is scoped to.
func (c *Client) GetTokenInfo(ctx context.Context) (TokenInfo, error) {
	var out TokenInfo
	err := c.doJSON(ctx, "GET", "/meta/token", nil, &out)
	return out, err
}

// DownloadOpenAPISpec downloads the current OpenAPI specification as YAML.
func (c *Client) DownloadOpenAPISpec(ctx context.Context) ([]byte, error) {
	res, err := c.doRaw(ctx, "GET", "/openapi.yaml", nil, nil)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}
