package regfishapi

import (
	"context"
	"strings"
)

// ScopeACMEDNSChallenge is the Scope of the platform credential regfish issues
// for ACME DNS-01 challenges. The API restricts such a key to adding, patching
// and deleting _acme-challenge TXT records and to GetTokenInfo, whatever
// permissions it carries.
const ScopeACMEDNSChallenge = "acme-dns-challenge"

// KeyKind classifies how the API evaluates a key's authorization.
type KeyKind int

const (
	// KeyKindUnknown means no key metadata is available: the zero TokenInfo,
	// or one from a GetTokenInfo call that failed.
	KeyKindUnknown KeyKind = iota
	// KeyKindLegacy is a key created before RBAC: Permissions is nil and the
	// API grants it full access.
	KeyKindLegacy
	// KeyKindRBAC is a key with a permission list. The list may be empty,
	// which is a valid state meaning "nothing beyond GetTokenInfo and the
	// OpenAPI spec".
	KeyKindRBAC
	// KeyKindCapability is a scope-bound platform credential such as an ACME
	// DNS-01 key. The API restricts it to a fixed set of operations regardless
	// of its permission list, which is why such a key must never be read as a
	// legacy full-access key.
	KeyKindCapability
)

// String implements fmt.Stringer.
func (k KeyKind) String() string {
	switch k {
	case KeyKindLegacy:
		return "legacy"
	case KeyKindRBAC:
		return "rbac"
	case KeyKindCapability:
		return "capability-scoped"
	default:
		return "unknown"
	}
}

// Kind reports how the API evaluates this key.
//
// Scope wins over Permissions, mirroring the server, where the scope gate runs
// before the RBAC gate. A capability-scoped key carries no permission list, so
// testing Permissions first would read it as a legacy full-access key,
// which is exactly backwards.
func (t TokenInfo) Kind() KeyKind {
	switch {
	case t.Scope != nil && *t.Scope != "":
		return KeyKindCapability
	case t.Permissions != nil:
		return KeyKindRBAC
	case t.KeyID == "":
		return KeyKindUnknown
	default:
		return KeyKindLegacy
	}
}

// IsLegacy reports whether the key predates RBAC and therefore has full access.
func (t TokenInfo) IsLegacy() bool { return t.Kind() == KeyKindLegacy }

// IsScopeLimited reports whether the key is a scope-bound platform credential,
// restricted by the API to a fixed set of operations whatever its permissions.
func (t TokenInfo) IsScopeLimited() bool { return t.Kind() == KeyKindCapability }

// ScopeName returns the key's capability scope, or "" for an ordinary key.
func (t TokenInfo) ScopeName() string {
	if t.Scope == nil {
		return ""
	}
	return *t.Scope
}

// Decision is the library's advisory expectation about a permission. It is
// never authoritative: the API decides, and it can refuse for reasons no key
// metadata reveals (Domain-Guardian, ownership, plan entitlements, quotas).
type Decision int

const (
	// DecisionUnknown means the library cannot say. It is returned for
	// capability-scoped credentials, whose permission list does not describe
	// what they may do, and for a TokenInfo that was never populated.
	DecisionUnknown Decision = iota
	// DecisionAllowed means the key holds the permission, or is a legacy key
	// with full access.
	DecisionAllowed
	// DecisionDenied means the key has a permission list that does not contain
	// this permission.
	DecisionDenied
)

// String implements fmt.Stringer.
func (d Decision) String() string {
	switch d {
	case DecisionAllowed:
		return "allowed"
	case DecisionDenied:
		return "denied"
	default:
		return "unknown"
	}
}

// Permits reports what the library expects the API to decide for permission.
//
// Unlike HasPermission it never claims access it cannot vouch for. A
// capability-scoped credential must clear the scope gate as well as the
// permission gate, and the scope gate is not described by any permission, so a
// permission it does hold yields DecisionUnknown rather than DecisionAllowed.
//
// A permission list is authoritative in the other direction whatever the key's
// scope: the server runs its RBAC gate on every key that has a list, so a
// permission the list omits will be refused. That is why an absent permission
// reports DecisionDenied even for a scoped key.
//
// Permits is advisory. Treat DecisionDenied as "do not bother" and
// DecisionAllowed as "probably", never as a reason to skip handling a denial.
func (t TokenInfo) Permits(permission string) Decision {
	if t.Permissions != nil {
		for _, p := range t.Permissions {
			if p == permission {
				if t.Kind() == KeyKindCapability {
					// Held, but the scope gate is a second hurdle this metadata
					// says nothing about.
					return DecisionUnknown
				}
				return DecisionAllowed
			}
		}
		return DecisionDenied
	}

	if t.Kind() == KeyKindLegacy {
		return DecisionAllowed
	}
	// A scoped key without a permission list, or an unpopulated TokenInfo.
	return DecisionUnknown
}

// PermissionReport is the result of a startup permission check.
type PermissionReport struct {
	// Token is the metadata the report was derived from.
	Token TokenInfo
	// Kind is Token.Kind(), lifted for convenience.
	Kind KeyKind
	// Scope is the capability scope, or "" for an ordinary key.
	Scope string
	// Requested holds the permissions that were checked, in the order given.
	Requested []string
	// Granted, Missing and Undetermined partition Requested.
	//
	// Undetermined is where a capability-scoped credential lands: it must clear
	// a scope gate that permissions do not describe, so holding the permission
	// does not mean the call will be allowed. An unpopulated TokenInfo lands
	// there too. Gating a deployment on len(Missing) alone therefore passes a
	// scope-bound key that cannot do the work; use Satisfied.
	Granted      []string
	Missing      []string
	Undetermined []string
}

// Satisfied reports whether every requested permission was positively
// confirmed: nothing missing and nothing undetermined.
//
// It is the honest gate for a startup check. It is still only a statement about
// the key's permissions: Domain-Guardian rules, domain ownership, plan
// entitlements and quotas are invisible here, so a satisfied report is not a
// promise that a later call will succeed.
func (r PermissionReport) Satisfied() bool {
	return len(r.Missing) == 0 && len(r.Undetermined) == 0
}

// String implements fmt.Stringer and renders a single log line naming the key,
// its kind and any missing permissions.
func (r PermissionReport) String() string {
	var b strings.Builder
	b.WriteString("regfish API key ")
	if r.Token.KeyID != "" {
		b.WriteString(r.Token.KeyID)
	} else {
		b.WriteString("(unknown)")
	}
	b.WriteString(" [")
	b.WriteString(r.Kind.String())
	if r.Scope != "" {
		b.WriteString(":")
		b.WriteString(r.Scope)
	}
	b.WriteString("]")

	switch {
	case len(r.Missing) > 0 && len(r.Undetermined) > 0:
		b.WriteString(": missing ")
		b.WriteString(strings.Join(r.Missing, ", "))
		b.WriteString("; cannot confirm ")
		b.WriteString(strings.Join(r.Undetermined, ", "))
	case len(r.Missing) > 0:
		b.WriteString(": missing ")
		b.WriteString(strings.Join(r.Missing, ", "))
	case len(r.Undetermined) > 0 && r.Kind == KeyKindCapability:
		b.WriteString(": scope-bound credential, permissions do not describe what it may do (")
		b.WriteString(strings.Join(r.Undetermined, ", "))
		b.WriteString(")")
	case len(r.Undetermined) > 0:
		b.WriteString(": cannot confirm ")
		b.WriteString(strings.Join(r.Undetermined, ", "))
	case len(r.Granted) > 0:
		b.WriteString(": holds ")
		b.WriteString(strings.Join(r.Granted, ", "))
	}
	return b.String()
}

// CheckPermissions compares the key metadata against the permissions a program
// intends to use. It performs no request; see Client.CheckPermissions.
func (t TokenInfo) CheckPermissions(permissions ...string) PermissionReport {
	report := PermissionReport{
		Token:     t,
		Kind:      t.Kind(),
		Scope:     t.ScopeName(),
		Requested: permissions,
	}
	for _, p := range permissions {
		switch t.Permits(p) {
		case DecisionAllowed:
			report.Granted = append(report.Granted, p)
		case DecisionDenied:
			report.Missing = append(report.Missing, p)
		default:
			// A scope-bound credential or an unpopulated TokenInfo. Reporting
			// these as missing would diagnose a perfectly good ACME credential
			// as broken; reporting them as granted would hide a key that
			// cannot do the work.
			report.Undetermined = append(report.Undetermined, p)
		}
	}
	return report
}

// CheckPermissions reports how the API key in use relates to the permissions
// this program needs. It performs exactly one request (GET /meta/token, the one
// endpoint every valid key may call) and never blocks, alters or pre-empts any
// other call.
//
// Call it once at startup and log or act on the report, so a misconfigured key
// fails the deployment instead of the first write hours later:
//
//	r, err := client.CheckPermissions(ctx, regfishapi.PermissionDNSWrite)
//	if err != nil {
//		log.Fatal(err)
//	}
//	if !r.Satisfied() {
//		log.Fatal(r)
//	}
//
// Gate on Satisfied rather than on len(Missing): a capability-scoped credential
// has no missing permissions and still cannot do the work, so a Missing-only
// check would wave it through.
//
// The report only reflects the key's permissions and scope. It cannot see
// Domain-Guardian rules, domain ownership, plan entitlements or daily quotas,
// so a satisfied report is not a promise that a later call will succeed.
//
// On error the returned report has Kind KeyKindUnknown.
func (c *Client) CheckPermissions(ctx context.Context, permissions ...string) (PermissionReport, error) {
	info, err := c.GetTokenInfo(ctx)
	if err != nil {
		return PermissionReport{Requested: permissions}, err
	}
	return info.CheckPermissions(permissions...), nil
}
