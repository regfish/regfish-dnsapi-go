package regfishapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tokenServer(t *testing.T, response string) *Client {
	t.Helper()
	return newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/meta/token", r.URL.Path)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":`+response+`}`)
	})
}

// The three key classes, decoded through the real response path.
func TestKeyKindFromWire(t *testing.T) {
	cases := []struct {
		name     string
		response string
		want     KeyKind
	}{
		{
			name:     "legacy key: permissions null",
			response: `{"key_id":"kAbC","token_l4":"7f2a","permissions":null,"scope":null,"customer_id":42}`,
			want:     KeyKindLegacy,
		},
		{
			name:     "RBAC key with grants",
			response: `{"key_id":"kAbC","token_l4":"7f2a","permissions":["dns:read"],"scope":null,"customer_id":42}`,
			want:     KeyKindRBAC,
		},
		{
			// An RBAC key granted nothing is a valid state and the opposite of
			// a legacy key — encoding/json is what preserves the distinction.
			name:     "RBAC key with no grants: permissions []",
			response: `{"key_id":"kAbC","token_l4":"7f2a","permissions":[],"scope":null,"customer_id":42}`,
			want:     KeyKindRBAC,
		},
		{
			// The inversion the server's own security review warned about: an
			// ACME key is RBAC=0, so its permission list is null. Reading
			// permissions before scope would call it a full-access key.
			name:     "capability-scoped key: null permissions but a scope",
			response: `{"key_id":"kAbC","token_l4":"7f2a","permissions":null,"scope":"acme-dns-challenge","customer_id":42}`,
			want:     KeyKindCapability,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := tokenServer(t, tc.response).GetTokenInfo(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tc.want, info.Kind())
		})
	}
}

func TestNilAndEmptyPermissionsAreOpposites(t *testing.T) {
	legacy, err := tokenServer(t, `{"key_id":"k","permissions":null,"scope":null,"customer_id":1}`).
		GetTokenInfo(context.Background())
	require.NoError(t, err)

	empty, err := tokenServer(t, `{"key_id":"k","permissions":[],"scope":null,"customer_id":1}`).
		GetTokenInfo(context.Background())
	require.NoError(t, err)

	assert.Nil(t, legacy.Permissions)
	assert.NotNil(t, empty.Permissions)
	assert.Len(t, empty.Permissions, 0)

	assert.Equal(t, DecisionAllowed, legacy.Permits(PermissionDNSWrite), "legacy key has full access")
	assert.Equal(t, DecisionDenied, empty.Permits(PermissionDNSWrite), "empty grant list denies everything")

	assert.True(t, legacy.IsLegacy())
	assert.False(t, empty.IsLegacy())
}

// An absent field is not the same as an explicit null: encoding/json leaves the
// destination untouched, so it would silently read as a legacy full-access key.
func TestAbsentPermissionsFieldIsRejected(t *testing.T) {
	_, err := tokenServer(t, `{"key_id":"kAbC","token_l4":"7f2a","scope":null,"customer_id":42}`).
		GetTokenInfo(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTokenInfoIncomplete)
}

func TestPermitsIsScopeAware(t *testing.T) {
	info, err := tokenServer(t, `{"key_id":"k","permissions":null,"scope":"acme-dns-challenge","customer_id":1}`).
		GetTokenInfo(context.Background())
	require.NoError(t, err)

	assert.True(t, info.IsScopeLimited())
	assert.Equal(t, ScopeACMEDNSChallenge, info.ScopeName())
	assert.False(t, info.IsLegacy(), "a scoped credential is not a legacy full-access key")

	// The library cannot answer a permission question for a credential whose
	// authority does not come from permissions.
	assert.Equal(t, DecisionUnknown, info.Permits(PermissionDNSWrite))

	// HasPermission keeps its published behaviour, which is exactly why Permits
	// exists.
	assert.True(t, info.HasPermission(PermissionDNSWrite))
}

func TestZeroTokenInfoClaimsNothing(t *testing.T) {
	var zero TokenInfo
	assert.Equal(t, KeyKindUnknown, zero.Kind())
	assert.Equal(t, DecisionUnknown, zero.Permits(PermissionDNSRead))
	assert.False(t, zero.IsLegacy())
	assert.Equal(t, "", zero.ScopeName())
}

func TestCheckPermissionsPartitionsRequested(t *testing.T) {
	client := tokenServer(t, `{"key_id":"kAbC","token_l4":"7f2a","permissions":["dns:read","dns:write"],"scope":null,"customer_id":42}`)

	report, err := client.CheckPermissions(context.Background(),
		PermissionDNSRead, PermissionDNSWrite, PermissionTLSWrite, PermissionDomainWrite)
	require.NoError(t, err)

	assert.Equal(t, KeyKindRBAC, report.Kind)
	assert.Equal(t, []string{PermissionDNSRead, PermissionDNSWrite}, report.Granted)
	assert.Equal(t, []string{PermissionTLSWrite, PermissionDomainWrite}, report.Missing)
	assert.Contains(t, report.String(), "kAbC")
	assert.Contains(t, report.String(), "tls:write")
}

func TestCheckPermissionsLeavesNonRBACKeysUndiagnosed(t *testing.T) {
	t.Run("legacy holds everything", func(t *testing.T) {
		report, err := tokenServer(t, `{"key_id":"k","permissions":null,"scope":null,"customer_id":1}`).
			CheckPermissions(context.Background(), PermissionTLSWrite)
		require.NoError(t, err)
		assert.Empty(t, report.Missing)
		assert.Empty(t, report.Undetermined)
		assert.True(t, report.Satisfied())
		assert.Equal(t, KeyKindLegacy, report.Kind)
	})

	t.Run("scoped credential is undetermined, not broken and not fine", func(t *testing.T) {
		report, err := tokenServer(t, `{"key_id":"k","permissions":null,"scope":"acme-dns-challenge","customer_id":1}`).
			CheckPermissions(context.Background(), PermissionDNSWrite)
		require.NoError(t, err)
		assert.Equal(t, KeyKindCapability, report.Kind)
		assert.Empty(t, report.Missing, "an ACME key is not diagnosed as lacking a permission it never had")
		assert.Equal(t, []string{PermissionDNSWrite}, report.Undetermined)
		// A Missing-only gate would wave this key through even though it can
		// call almost nothing.
		assert.False(t, report.Satisfied())
		assert.Contains(t, report.String(), "scope-bound")
	})
}

// A key can carry a scope AND a permission list — the two server columns are
// independent. An absent permission is then still a firm answer, and swallowing
// it would report a broken key as healthy.
func TestScopedKeyWithPermissionListStillReportsMissing(t *testing.T) {
	client := tokenServer(t, `{"key_id":"kAbC","permissions":["dns:read"],"scope":"acme-dns-challenge","customer_id":42}`)

	info, err := client.GetTokenInfo(context.Background())
	require.NoError(t, err)
	assert.Equal(t, KeyKindCapability, info.Kind())

	// Not in the list: the server's RBAC gate will refuse it whatever the scope.
	assert.Equal(t, DecisionDenied, info.Permits(PermissionDNSWrite))
	// In the list, but the scope gate is a second hurdle permissions cannot
	// describe.
	assert.Equal(t, DecisionUnknown, info.Permits(PermissionDNSRead))

	report, err := client.CheckPermissions(context.Background(), PermissionDNSRead, PermissionDNSWrite)
	require.NoError(t, err)
	assert.Equal(t, []string{PermissionDNSWrite}, report.Missing)
	assert.Equal(t, []string{PermissionDNSRead}, report.Undetermined)
	assert.False(t, report.Satisfied())
}

// TokenInfo must not carry an UnmarshalJSON method: a promoted one makes the
// embedding struct satisfy json.Unmarshaler and silently drops its own fields.
func TestTokenInfoIsSafeToEmbed(t *testing.T) {
	type cached struct {
		TokenInfo
		Label string `json:"label"`
		Seen  int64  `json:"seen"`
	}

	var c cached
	require.NoError(t, json.Unmarshal([]byte(
		`{"key_id":"k","permissions":["dns:read"],"scope":null,"customer_id":7,"label":"prod","seen":1700000000}`), &c))

	assert.Equal(t, "k", c.KeyID)
	assert.Equal(t, "prod", c.Label, "an embedded TokenInfo must not swallow sibling fields")
	assert.Equal(t, int64(1700000000), c.Seen)
}

func TestParseTokenInfoGuardsCachedPayloads(t *testing.T) {
	good, err := ParseTokenInfo([]byte(`{"key_id":"k","permissions":null,"scope":null,"customer_id":1}`))
	require.NoError(t, err)
	assert.Equal(t, KeyKindLegacy, good.Kind())

	_, err = ParseTokenInfo([]byte(`{"key_id":"k","scope":null,"customer_id":1}`))
	require.Error(t, err, "an absent permissions member must not read as full access")
	assert.ErrorIs(t, err, ErrTokenInfoIncomplete)

	_, err = ParseTokenInfo(nil)
	assert.ErrorIs(t, err, ErrTokenInfoMalformed)

	_, err = ParseTokenInfo([]byte(`not json`))
	assert.ErrorIs(t, err, ErrTokenInfoMalformed)

	// The same guard must apply on the client path, matchable without reading
	// the message.
	_, err = tokenServer(t, `{"key_id":"k","scope":null,"customer_id":1}`).GetTokenInfo(context.Background())
	assert.ErrorIs(t, err, ErrTokenInfoIncomplete)
}

func TestCheckPermissionsReportsUnknownOnError(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"message":"Unauthorized"}`)
	})

	report, err := client.CheckPermissions(context.Background(), PermissionDNSRead)
	require.Error(t, err)
	assert.Equal(t, DenialUnauthenticated, DenialOf(err))
	assert.Equal(t, KeyKindUnknown, report.Kind)
	assert.Equal(t, []string{PermissionDNSRead}, report.Requested)
}

func TestCheckPermissionsIssuesExactlyOneRequest(t *testing.T) {
	var calls []string
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"key_id":"k","permissions":["dns:read"],"scope":null,"customer_id":1}}`)
	})

	_, err := client.CheckPermissions(context.Background(),
		PermissionDNSRead, PermissionDNSWrite, PermissionTLSRead)
	require.NoError(t, err)
	assert.Equal(t, []string{"/meta/token"}, calls, "one probe regardless of how many permissions are checked")
}

// A key the library knows to be under-scoped must still reach the wire: the
// server is the only authority, and a locally synthesised refusal would be
// unfixable by the user when the local view is stale.
func TestClientNeverRefusesLocally(t *testing.T) {
	var calls []string
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		if r.URL.Path == "/meta/token" {
			_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"key_id":"k","permissions":[],"scope":null,"customer_id":1}}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"message":"API key lacks permission 'dns:write'."}`)
	})

	report, err := client.CheckPermissions(context.Background(), PermissionDNSWrite)
	require.NoError(t, err)
	require.Equal(t, []string{PermissionDNSWrite}, report.Missing, "the library knows this will fail")

	_, err = client.AddRecord(context.Background(), Record{Name: "www.example.com.", Type: RecordTypeA, Data: "10.0.0.1"})
	require.Error(t, err)

	// The request went out, and the denial the caller sees is the server's own,
	// carrying the permission name — not something the library invented.
	assert.Equal(t, []string{"/meta/token", "/dns/rr"}, calls)
	assert.Equal(t, DenialPermission, DenialOf(err))
	perm, ok := MissingPermission(err)
	require.True(t, ok)
	assert.Equal(t, PermissionDNSWrite, perm)
}

func TestTokenInfoRoundTripsThroughJSON(t *testing.T) {
	// The custom UnmarshalJSON must not drop any field.
	const raw = `{"key_id":"kAbC","token_l4":"7f2a","permissions":["dns:read"],"scope":"acme-dns-challenge","customer_id":42}`
	var info TokenInfo
	require.NoError(t, json.Unmarshal([]byte(raw), &info))

	assert.Equal(t, "kAbC", info.KeyID)
	assert.Equal(t, "7f2a", info.TokenL4)
	assert.Equal(t, []string{"dns:read"}, info.Permissions)
	require.NotNil(t, info.Scope)
	assert.Equal(t, ScopeACMEDNSChallenge, *info.Scope)
	assert.Equal(t, 42, info.CustomerID)
}

func TestKindAndDecisionStrings(t *testing.T) {
	assert.Equal(t, "legacy", KeyKindLegacy.String())
	assert.Equal(t, "rbac", KeyKindRBAC.String())
	assert.Equal(t, "capability-scoped", KeyKindCapability.String())
	assert.Equal(t, "unknown", KeyKindUnknown.String())
	assert.Equal(t, "allowed", DecisionAllowed.String())
	assert.Equal(t, "denied", DecisionDenied.String())
	assert.Equal(t, "unknown", DecisionUnknown.String())
}
