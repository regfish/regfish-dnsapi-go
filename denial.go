package regfishapi

import (
	"errors"
	"net/http"
	"strings"
)

// Message prefixes the API uses for its authorization denials.
//
// Each is matched as a prefix, never as a regular expression: two of the three
// 403 templates are character-identical apart from their leading noun phrase,
// so a loosely anchored pattern would cross-match them.
const (
	// The Domain-Guardian block of the DNS record and DNSSEC endpoints, which
	// carries CodeFailed rather than CodeDomainGuardBlocked.
	guardianPrefix = "Blocked by Domain Guardian"
	// The three HTTP 403 refusals of the authorization layer.
	lacksPermissionPrefix  = "API key lacks permission '"
	acmeNotPermittedPrefix = "ACME credential is not permitted to call '"
	keyNotPermittedPrefix  = "API key is not permitted to call '"
	// An ACME credential that oversteps its capability is refused with
	// CodeResourceRecordNotAllowed, the same code an ordinary CNAME validation
	// error uses. This prefix is what separates the two.
	acmeCapabilityPrefix = "ACME credential may only "
)

// Denial classifies why the API refused a request.
//
// The classification is derived from the response, never from a local copy of
// the server's permission model: the pair (HTTP status, presence and value of
// the "code" member) does the work, and message text only refines an already
// established denial. An unrecognised message therefore degrades to the
// coarser value, never to DenialNone.
type Denial int

const (
	// DenialNone means err is not a recognised authorization failure. It is
	// also returned for errors that are not *APIError and for denial shapes
	// this version does not know about. Never read it as "the request was
	// permitted".
	DenialNone Denial = iota
	// DenialUnauthenticated is HTTP 401: the key was absent, malformed,
	// unknown or deactivated. The API does not distinguish these four.
	DenialUnauthenticated
	// DenialPermission means the key does not hold the permission the
	// operation requires. MissingPermission names it when the API did.
	DenialPermission
	// DenialScope means a scope-bound platform credential (see
	// ScopeACMEDNSChallenge) may not call this operation at all. Granting the
	// key more permissions does not help; a different key does.
	DenialScope
	// DenialUnmappedOperation means the server has no permission mapping for
	// the operation and denied it fail-closed. This is a server-side gap, not
	// an under-scoped key: no grant lifts it, and it affects every scoped key
	// at once. Worth reporting to regfish.
	DenialUnmappedOperation
	// DenialGuardian means the Domain-Guardian blocked the change. It is
	// permanent until a human confirms the change in the regfish dash or
	// exempts this API key there.
	DenialGuardian
	// DenialQuota means a rate limit or budget was exhausted. The daily
	// budgets (nameserver changes, auth codes, certificate orders) reset on
	// the UTC calendar day; the throttle on failed sign-ins names its wait in
	// a Retry-After header (see RetryAfter); the ACME limiter counts per
	// minute and per day.
	DenialQuota
	// DenialAccountLocked means the account is locked (CodeCustomerAccountLocked):
	// write requests are refused, reads still work. No key and no permission
	// helps; only regfish support can lift the lock.
	DenialAccountLocked
)

// quotaCodes are the codes of the budgets and limiters. They decide a quota
// denial whatever the status, because the certificate-order budget arrives
// as HTTP 500 in API version 1.12.0.
var quotaCodes = map[int]bool{
	CodeNameserverRateLimited:         true,
	CodeAuthinfoRateLimited:           true,
	CodeDomainAvailabilityRateLimited: true,
	CodeDNSReturnRateLimited:          true,
	CodeAssistantRateLimited:          true,
	CodeOrderPrepareRateLimited:       true,
	CodeTLSCertificateRateLimited:     true,
}

// String implements fmt.Stringer.
func (d Denial) String() string {
	switch d {
	case DenialUnauthenticated:
		return "unauthenticated"
	case DenialPermission:
		return "permission"
	case DenialScope:
		return "scope"
	case DenialUnmappedOperation:
		return "unmapped-operation"
	case DenialGuardian:
		return "domain-guardian"
	case DenialQuota:
		return "quota"
	case DenialAccountLocked:
		return "account-locked"
	default:
		return "none"
	}
}

// DenialOf classifies err. It returns DenialNone for errors that are not
// *APIError and for failures that are not authorization decisions.
func DenialOf(err error) Denial {
	var e *APIError
	if !errors.As(err, &e) {
		return DenialNone
	}

	// The Domain-Guardian is matched first and independently of the status:
	// domains.ts serves it as 403 with CodeDomainGuardBlocked, records.ts and
	// dnssec.ts as 500 with CodeFailed and the text in "error". Checking the
	// code before the prose means this upgrades to a purely structural match by
	// itself once the server emits 18002 everywhere.
	if e.Code == CodeDomainGuardBlocked ||
		strings.HasPrefix(e.Detail, guardianPrefix) ||
		strings.HasPrefix(e.Message, guardianPrefix) {
		return DenialGuardian
	}

	// The account lock has a code of its own and must not read as a missing
	// permission, which every other 403 falls back to below.
	if e.Code == CodeCustomerAccountLocked {
		return DenialAccountLocked
	}
	if quotaCodes[e.Code] {
		return DenialQuota
	}

	// A scope-bound credential overstepping its capability is refused by
	// acme.ts with a record-level code rather than a 403, so it needs its own
	// arm. The prefix is load-bearing: the same status and code carry ordinary
	// payload validation errors, which are the caller's to fix.
	if e.StatusCode == http.StatusExpectationFailed &&
		e.Code == CodeResourceRecordNotAllowed &&
		strings.HasPrefix(e.Detail, acmeCapabilityPrefix) {
		return DenialScope
	}

	switch e.StatusCode {
	case http.StatusUnauthorized:
		return DenialUnauthenticated
	case http.StatusTooManyRequests:
		return DenialQuota
	case http.StatusForbidden:
		switch {
		case strings.HasPrefix(e.Message, acmeNotPermittedPrefix):
			return DenialScope
		case strings.HasPrefix(e.Message, keyNotPermittedPrefix):
			return DenialUnmappedOperation
		default:
			// Every other 403 is still an authorization decision about this
			// credential, including message templates a future server version
			// may introduce.
			return DenialPermission
		}
	default:
		return DenialNone
	}
}

// IsPermissionDenied reports whether the API refused err because of what this
// credential is allowed to do: a missing permission, a scope-bound credential,
// or an operation the server has not mapped.
//
// It is false for a Domain-Guardian block, which has a different remedy (see
// IsDomainGuardianBlocked), and false for HTTP 401, which means the key was not
// accepted at all. Use DenialOf when the three sub-cases need different
// handling.
func IsPermissionDenied(err error) bool {
	switch DenialOf(err) {
	case DenialPermission, DenialScope, DenialUnmappedOperation:
		return true
	default:
		return false
	}
}

// IsDomainGuardianBlocked reports whether the Domain-Guardian blocked the
// change. The block is permanent until a human confirms the change in the
// regfish dash or exempts this API key on the domain's protection page.
//
// The API reports it in two incompatible shapes: HTTP 403 with
// CodeDomainGuardBlocked on the domain endpoints, but HTTP 500 with CodeFailed
// on the DNS record endpoints, where status and code alone cannot tell it from
// a genuine server fault. Callers that retry on 5xx must check this first, or
// they will retry a decision that can never succeed. IsRetryable does.
//
// One case is beyond reach: on PUT and on cancel of /dns/{domain}/dnssec the
// guardian block is also HTTP 500, which those operations do not document, so
// the API replaces the body with a generic server error. Nothing in the
// response identifies it, here or in any other client.
func IsDomainGuardianBlocked(err error) bool { return DenialOf(err) == DenialGuardian }

// IsPermanent reports whether err is a denial that no retry can clear:
// authentication, permission, scope, an unmapped operation or a
// Domain-Guardian block. A quota denial is not permanent: it clears when the
// window or the calendar day rolls over.
//
// IsPermanent is one-directional. False means "not known to be permanent", not
// "safe to retry": several policy refusals the library deliberately does not
// classify are permanent too, notably the plan and chargeable-TLD gates that
// share HTTP 409 and CodeNameserverChangeNotAllowed with a transient
// transfer-in-progress. Cap your retries either way.
func IsPermanent(err error) bool {
	switch DenialOf(err) {
	case DenialNone, DenialQuota:
		return false
	default:
		return true
	}
}

// MissingPermission returns the permission the API named when it denied the
// request, e.g. "dns:write", and reports whether the denial named one at all.
//
// Only the missing-permission denial carries a permission; scope and
// unmapped-operation denials name an operation instead; see DeniedOperation.
//
// The value comes from the response, so it is always current: the library keeps
// no local operation-to-permission table.
func MissingPermission(err error) (string, bool) {
	var e *APIError
	if !errors.As(err, &e) {
		return "", false
	}
	return quotedAfter(e.Message, lacksPermissionPrefix)
}

// DeniedOperation returns the operationId the API named when it refused a
// scope-bound credential or an operation it has no permission mapping for, and
// reports whether the denial named one.
func DeniedOperation(err error) (string, bool) {
	var e *APIError
	if !errors.As(err, &e) {
		return "", false
	}
	if op, ok := quotedAfter(e.Message, acmeNotPermittedPrefix); ok {
		return op, true
	}
	return quotedAfter(e.Message, keyNotPermittedPrefix)
}

// quotedAfter returns the text between the single quote that ends prefix and
// the next single quote in s.
func quotedAfter(s, prefix string) (string, bool) {
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	rest := s[len(prefix):]
	end := strings.IndexByte(rest, '\'')
	if end <= 0 {
		return "", false
	}
	return rest[:end], true
}

// Reason returns the API's human readable explanation, without the status and
// code prefix that Error adds.
//
// The API puts the text in "message" on some endpoints and in "error" on
// others (the same Domain-Guardian block uses "message" on the domain
// endpoints and "error" on the record and DNSSEC endpoints), so Reason reads
// both.
//
// When both are set, "error" comes first: the one response that populates both
// carries the diagnosis there and a follow-up instruction in "message"
// ("Invalid JSON payload received." + "Please check your request and try
// again."), so the other order reads as though the instruction caused the
// error.
func (e *APIError) Reason() string {
	switch {
	case e.Detail != "" && e.Message != "":
		return e.Detail + " " + e.Message
	case e.Detail != "":
		return e.Detail
	default:
		return e.Message
	}
}
