package regfishapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errFor drives a real request through the client so the classifier is
// exercised against the decode path a caller actually gets, not a hand-built
// *APIError.
func errFor(t *testing.T, status int, body string) error {
	t.Helper()
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	_, err := client.GetRecordByRRID(context.Background(), 1)
	require.Error(t, err)
	return err
}

// Response shapes the classifier must recognise.
func TestDenialOfEveryWireShape(t *testing.T) {
	const guardianText = "Blocked by Domain Guardian: this action requires an interactive 2FA confirmation. " +
		"Exempt this API key on the domain protection page (Schutz) to allow API writes."

	cases := []struct {
		name   string
		status int
		body   string
		want   Denial
	}{
		{
			name:   "missing or invalid key",
			status: http.StatusUnauthorized,
			body:   `{"success":false,"message":"Unauthorized"}`,
			want:   DenialUnauthenticated,
		},
		{
			name:   "scope refusal",
			status: http.StatusForbidden,
			body:   `{"success":false,"message":"Scoped credential is not permitted to call 'ListDomains'."}`,
			want:   DenialScope,
		},
		{
			name:   "RBAC missing permission",
			status: http.StatusForbidden,
			body:   `{"success":false,"message":"API key lacks permission 'dns:write'."}`,
			want:   DenialPermission,
		},
		{
			name:   "RBAC unmapped operation",
			status: http.StatusForbidden,
			body:   `{"success":false,"message":"API key is not permitted to call 'SomeNewOperation'."}`,
			want:   DenialUnmappedOperation,
		},
		{
			name:   "guardian on nameservers",
			status: http.StatusForbidden,
			body:   `{"success":false,"code":18002,"message":"Domain-Guardian is active for nameserver changes on this domain. Please confirm the change in the regfish dash."}`,
			want:   DenialGuardian,
		},
		{
			name:   "guardian on auth code",
			status: http.StatusForbidden,
			body:   `{"success":false,"code":18002,"message":"Domain-Guardian is active for auth-code requests on this domain. Please confirm in the regfish dash."}`,
			want:   DenialGuardian,
		},
		{
			name:   "guardian on record write",
			status: http.StatusForbidden,
			body:   fmt.Sprintf(`{"success":false,"code":18002,"error":%q}`, guardianText),
			want:   DenialGuardian,
		},
		{
			name:   "locked account",
			status: http.StatusForbidden,
			body:   `{"success":false,"code":21001,"error":"Account locked: write access is suspended."}`,
			want:   DenialAccountLocked,
		},
		{
			name:   "blocked access",
			status: http.StatusForbidden,
			body:   `{"success":false,"code":21002,"error":"Access suspended. Please contact support."}`,
			want:   DenialAccessBlocked,
		},
		{
			name:   "guardian on record write, API before 1.14.0",
			status: http.StatusInternalServerError,
			body:   fmt.Sprintf(`{"success":false,"code":1,"error":%q}`, guardianText),
			want:   DenialGuardian,
		},
		{
			name:   "guardian on DNSSEC, API before 1.14.0",
			status: http.StatusInternalServerError,
			body:   fmt.Sprintf(`{"success":false,"code":1,"error":%q}`, guardianText),
			want:   DenialGuardian,
		},
		{
			// Same status and same code as the guardian block above. Only the
			// prose separates them, and getting this wrong means either
			// retrying a permanent denial or giving up on a transient fault.
			name:   "genuine internal failure, same status and code",
			status: http.StatusInternalServerError,
			body:   `{"success":false,"code":1,"error":"Could not update record"}`,
			want:   DenialNone,
		},
		{
			name:   "daily auth-code budget",
			status: http.StatusTooManyRequests,
			body:   `{"success":false,"code":18007,"message":"Daily auth-code limit reached (3/domain, 10/account per day)."}`,
			want:   DenialQuota,
		},
		{
			name:   "daily nameserver budget",
			status: http.StatusTooManyRequests,
			body:   `{"success":false,"code":18004,"message":"Daily nameserver-change limit reached for this domain (5/day)."}`,
			want:   DenialQuota,
		},
		{
			name:   "limiter without a code of its own",
			status: http.StatusTooManyRequests,
			body:   `{"success":false,"code":1,"error":"Rate limit exceeded"}`,
			want:   DenialQuota,
		},
		{
			// Shares status and code with the scope refusal below, so
			// only the prose keeps an ordinary payload error from being
			// reported as a permanent authorization denial.
			name:   "CNAME at apex: a payload error, not a denial",
			status: http.StatusExpectationFailed,
			body:   `{"success":false,"code":15004,"error":"CNAME cannot be the same as the domain apex. Consider using an ALIAS record instead."}`,
			want:   DenialNone,
		},
		{
			name:   "scoped key oversteps its capability",
			status: http.StatusExpectationFailed,
			body:   `{"success":false,"code":15004,"error":"Scoped credential may only manage TXT records"}`,
			want:   DenialScope,
		},
		{
			name:   "not found",
			status: http.StatusNotFound,
			body:   `{"success":false,"code":15001,"error":"Record not found"}`,
			want:   DenialNone,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := errFor(t, tc.status, tc.body)
			assert.Equal(t, tc.want, DenialOf(err), "denial classification")
		})
	}
}

func TestDenialOfNonAPIError(t *testing.T) {
	assert.Equal(t, DenialNone, DenialOf(errors.New("boom")))
	assert.Equal(t, DenialNone, DenialOf(nil))
	assert.False(t, IsPermanent(errors.New("boom")))
	assert.False(t, IsPermissionDenied(nil))
}

func TestGuardianAndGenericFiveHundredSeparate(t *testing.T) {
	guardian := errFor(t, http.StatusInternalServerError,
		`{"success":false,"code":1,"error":"Blocked by Domain Guardian: this action requires an interactive 2FA confirmation."}`)
	generic := errFor(t, http.StatusInternalServerError,
		`{"success":false,"code":1,"error":"Could not create record"}`)

	// Both are HTTP 500 with code 1: a retry policy keyed on status alone
	// cannot tell them apart, which is the whole point of the classifier.
	assert.Equal(t, StatusCode(guardian), StatusCode(generic))
	assert.Equal(t, ErrorCode(guardian), ErrorCode(generic))

	assert.True(t, IsDomainGuardianBlocked(guardian))
	assert.True(t, IsPermanent(guardian), "a guardian block can never succeed on retry")

	assert.False(t, IsDomainGuardianBlocked(generic))
	assert.False(t, IsPermanent(generic), "a genuine 500 may succeed on retry")
}

func TestGuardianMatchesCodeBeforeProse(t *testing.T) {
	// The code decides, the classifier does not need the prose.
	err := errFor(t, http.StatusForbidden, `{"success":false,"code":18002,"message":"anything at all"}`)
	assert.True(t, IsDomainGuardianBlocked(err))
	assert.False(t, IsPermissionDenied(err), "a guardian block is not an under-scoped key")
}

func TestMissingPermissionExtraction(t *testing.T) {
	err := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"API key lacks permission 'dns:write'."}`)

	perm, ok := MissingPermission(err)
	require.True(t, ok)
	assert.Equal(t, PermissionDNSWrite, perm)

	_, ok = DeniedOperation(err)
	assert.False(t, ok, "a missing-permission denial names no operation")
}

func TestDeniedOperationExtraction(t *testing.T) {
	scope := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"Scoped credential is not permitted to call 'RequestAuthinfoByDomain'."}`)
	op, ok := DeniedOperation(scope)
	require.True(t, ok)
	assert.Equal(t, "RequestAuthinfoByDomain", op)
	_, ok = MissingPermission(scope)
	assert.False(t, ok)

	unmapped := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"API key is not permitted to call 'FutureOperation'."}`)
	op, ok = DeniedOperation(unmapped)
	require.True(t, ok)
	assert.Equal(t, "FutureOperation", op)
}

// The scope and unmapped templates are the same sentence with a different
// subject, so a loose pattern would cross-match them, and they have opposite
// remedies.
func TestScopeAndUnmappedDoNotCrossMatch(t *testing.T) {
	scope := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"Scoped credential is not permitted to call 'ListDomains'."}`)
	unmapped := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"API key is not permitted to call 'ListDomains'."}`)

	assert.Equal(t, DenialScope, DenialOf(scope))
	assert.Equal(t, DenialUnmappedOperation, DenialOf(unmapped))
	assert.NotEqual(t, DenialOf(scope), DenialOf(unmapped))

	// Both are authorization denials, whatever their remedy. Without these the
	// predicate could be narrowed to DenialPermission alone and stay green,
	// leaving a caller retrying a refusal that can never be granted.
	assert.True(t, IsPermissionDenied(scope))
	assert.True(t, IsPermissionDenied(unmapped))
	assert.True(t, IsPermanent(scope))
	assert.True(t, IsPermanent(unmapped))
}

// The one decision IsPermanent exists to make: a quota clears on its own, every
// other denial does not.
func TestQuotaIsTheOnlyImpermanentDenial(t *testing.T) {
	quota := errFor(t, http.StatusTooManyRequests,
		`{"success":false,"code":18007,"message":"Daily auth-code limit reached (3/domain, 10/account per day)."}`)
	assert.Equal(t, DenialQuota, DenialOf(quota))
	assert.True(t, IsRateLimited(quota))
	assert.False(t, IsPermanent(quota), "a daily budget clears when the UTC day rolls over")
	assert.False(t, IsPermissionDenied(quota))

	unauth := errFor(t, http.StatusUnauthorized, `{"success":false,"message":"Unauthorized"}`)
	assert.True(t, IsPermanent(unauth), "a rejected key stays rejected")
	assert.False(t, IsPermissionDenied(unauth), "401 is not a permission decision")
}

// The guardian prose match must be anchored: a 500 that merely quotes the
// sentence inside a longer diagnostic is a genuine, retryable fault.
func TestGuardianProseIsAnchoredNotContained(t *testing.T) {
	quoted := errFor(t, http.StatusInternalServerError,
		`{"success":false,"code":1,"error":"Upstream said: Blocked by Domain Guardian"}`)
	assert.Equal(t, DenialNone, DenialOf(quoted))
	assert.False(t, IsDomainGuardianBlocked(quoted))
	assert.False(t, IsPermanent(quoted))
}

func TestUnrecognised403DegradesToPermission(t *testing.T) {
	// A message template this version has never seen must still classify as an
	// authorization denial, never as DenialNone.
	err := errFor(t, http.StatusForbidden, `{"success":false,"message":"Some future refusal."}`)
	assert.Equal(t, DenialPermission, DenialOf(err))
	assert.True(t, IsPermissionDenied(err))
	assert.True(t, IsPermanent(err))
}

func TestReasonReadsBothFields(t *testing.T) {
	// The record endpoints put the text in "error"...
	viaDetail := errFor(t, http.StatusInternalServerError,
		`{"success":false,"code":1,"error":"Blocked by Domain Guardian: confirm in the dash."}`)
	var e *APIError
	require.ErrorAs(t, viaDetail, &e)
	assert.Equal(t, "Blocked by Domain Guardian: confirm in the dash.", e.Reason())

	// ...the domain endpoints put it in "message".
	viaMessage := errFor(t, http.StatusForbidden,
		`{"success":false,"code":18002,"message":"Domain-Guardian is active."}`)
	require.ErrorAs(t, viaMessage, &e)
	assert.Equal(t, "Domain-Guardian is active.", e.Reason())

	// The only response that populates both is the one to malformed JSON: the
	// diagnosis is in "error", the follow-up
	// instruction in "message". Reading them the other way round would render
	// "Please check your request and try again.: Invalid JSON payload
	// received.", as if the instruction had caused the error.
	both := errFor(t, http.StatusBadRequest,
		`{"success":false,"error":"Invalid JSON payload received.","message":"Please check your request and try again."}`)
	require.ErrorAs(t, both, &e)
	assert.Equal(t, "Invalid JSON payload received. Please check your request and try again.", e.Reason())
	assert.Contains(t, both.Error(), "Invalid JSON payload received. Please check")
}

func TestDenialStrings(t *testing.T) {
	for d, want := range map[Denial]string{
		DenialNone:              "none",
		DenialUnauthenticated:   "unauthenticated",
		DenialPermission:        "permission",
		DenialScope:             "scope",
		DenialUnmappedOperation: "unmapped-operation",
		DenialAccountLocked:     "account-locked",
		DenialAccessBlocked:     "access-blocked",
		DenialGuardian:          "domain-guardian",
		DenialQuota:             "quota",
	} {
		assert.Equal(t, want, d.String())
	}
	assert.Equal(t, "none", Denial(99).String(), "an unknown value must not read as a denial")
}

// The phrases of a scope refusal count only right after the name of the scope.
func TestScopeRefusalIsAnchored(t *testing.T) {
	quoted := errFor(t, http.StatusExpectationFailed,
		`{"success":false,"code":15004,"error":"TXT value rejected: this credential may only be read"}`)
	assert.Equal(t, DenialNone, DenialOf(quoted))

	prose := errFor(t, http.StatusForbidden,
		`{"success":false,"message":"The used credential is not permitted to call 'ListDomains'."}`)
	assert.Equal(t, DenialPermission, DenialOf(prose), "an unknown 403 stays an authorization denial")
	_, ok := DeniedOperation(prose)
	assert.False(t, ok)
}
