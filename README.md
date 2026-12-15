# regfish DNS & TLS API Go Client

[![CI](https://github.com/regfish/regfish-dnsapi-go/actions/workflows/ci.yml/badge.svg)](https://github.com/regfish/regfish-dnsapi-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/regfish/regfish-dnsapi-go.svg)](https://pkg.go.dev/github.com/regfish/regfish-dnsapi-go)
[![Go Report Card](https://goreportcard.com/badge/github.com/regfish/regfish-dnsapi-go)](https://goreportcard.com/report/github.com/regfish/regfish-dnsapi-go)

Go client for the regfish API v1: domains, DNS records and zones, DNSSEC,
web hosting and TLS certificates.

## Install

```bash
go get github.com/regfish/regfish-dnsapi-go
```

## Quick start

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	regfishapi "github.com/regfish/regfish-dnsapi-go"
)

func main() {
	client := regfishapi.NewClient(os.Getenv("RF_API_KEY"))
	ctx := context.Background()

	record, err := client.AddRecord(ctx, regfishapi.Record{
		Name: "www.example.com.",
		Type: regfishapi.RecordTypeA,
		Data: "10.2.3.4",
		TTL:  600,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("created rrid", record.ID)
}
```

The API key is created in the regfish dash under **Account → Security → API
keys** and is sent as the `x-api-key` header.

### Examples

Runnable programs live in [`examples/`](examples):

| Example | Shows |
| --- | --- |
| [`create-record`](examples/create-record) | create, read and delete a record; branching on the error code |
| [`permission-check`](examples/permission-check) | inspecting the key and failing a deploy on an under-scoped one |
| [`zone-export`](examples/zone-export) | zone summary and BIND export |
| [`resilient-writer`](examples/resilient-writer) | a retry loop that repeats only transient failures and recognises a create that already succeeded |

```bash
RF_API_KEY=... RF_TEST_DOMAIN=example.com go run ./examples/permission-check
```

### Configuration

```go
client := regfishapi.NewClient(apiKey,
	regfishapi.WithBaseURL("https://api.regfish.com"),
	regfishapi.WithHTTPClient(&http.Client{Timeout: 10 * time.Second}),
	regfishapi.WithUserAgent("my-app/1.0"),
)
```

The default endpoint is `https://api.regfish.de`. `https://api.regfish.com`
serves the same API and is the endpoint listed in the OpenAPI specification.

The client does not follow redirects: the API never sends one, and following
it would hand the `x-api-key` header to the host it names. A 3xx answer comes
back as `*APIError`. This also holds for a client passed with
`WithHTTPClient`, unless that client sets `CheckRedirect` itself. Response
bodies larger than 32 MiB fail with `ErrResponseTooLarge`.

A call that should return a record (`AddRecord`, `PatchRecord`,
`PatchRecordByRRID`, `GetRecordByRRID`) fails with `ErrIncompleteResponse` if
the API reports success without the record, so an empty `Record` never stands
in for one.

`RequestContext` sends a raw request to any path below the base URL. The path
must start with `/` (otherwise `ErrInvalidEndpoint`) and is used as given, so
escape values from elsewhere yourself.

A `Client` is safe for concurrent use; do not change its fields once it is in
use. Printing it with the `fmt` verbs shows the API key only as its last four
characters. A `Client` built without `NewClient` gets the same 60 second
timeout.

Documentation of the API: <https://docs.regfish.com>.

### Error handling

Every failed call returns an `*APIError` carrying the HTTP status as well as
the regfish error code and message:

```go
_, err := client.AddRecord(ctx, record)
switch {
case regfishapi.ErrorCode(err) == regfishapi.CodeResourceRecordAlreadyExists:
	// record with this name/type/data already exists
case regfishapi.IsRateLimited(err):
	// daily or per-minute limit reached
case err != nil:
	log.Fatal(err)
}
```

Use `err.Reason()` rather than reading `Message` or `Detail` directly: the API
puts its explanation in `message` on some endpoints and in `error` on others.

### Denials: why a call was refused

An HTTP status is not enough to decide what to do about a refusal. `DenialOf`
turns the response into one value you can branch on:

```go
switch regfishapi.DenialOf(err) {
case regfishapi.DenialPermission:
	if perm, ok := regfishapi.MissingPermission(err); ok {
		log.Fatalf("grant %s to this API key in the dash", perm)
	}
	log.Fatalf("this API key is not permitted to do that: %v", err)
case regfishapi.DenialScope:
	log.Fatal("this key is bound to a scope; use an ordinary API key")
case regfishapi.DenialUnmappedOperation:
	op, _ := regfishapi.DeniedOperation(err) // server-side gap, report it
	log.Fatalf("regfish has no permission mapping for %q", op)
case regfishapi.DenialGuardian:
	log.Print("Domain-Guardian blocked this; confirm it in the dash")
case regfishapi.DenialQuota:
	// wait: RetryAfter(err) if the API named a wait, else the UTC day
case regfishapi.DenialAccountLocked:
	log.Fatal("the account is locked for changes; contact regfish support")
case regfishapi.DenialAccessBlocked:
	log.Fatal("access to the account is blocked; contact regfish support")
case regfishapi.DenialUnauthenticated:
	log.Fatal("the API key was not accepted")
}
```

`MissingPermission` and `DeniedOperation` read the name out of the API's own
message, so they are never stale, but they report `false` if the server ever
rewords it. Always handle the not-ok branch.

The shorthands are `IsPermissionDenied`, `IsDomainGuardianBlocked` and
`IsPermanent`.

A locked account (`CodeCustomerAccountLocked`, HTTP 403) is its own denial,
`DenialAccountLocked`: writes are refused whatever the key holds, reads still
work, and only regfish support can lift it. It is not a missing permission.
Blocked access (`CodeCustomerAccessBlocked`, HTTP 403) is `DenialAccessBlocked`
and refuses reads as well.

### Retrying

Retry only what `IsRetryable` accepts: a request that got no answer, a 429
that is not a daily budget, and an HTTP 500, 502, 503 or 504 that is not a
Domain-Guardian block. Every 4xx except such a 429 is final.

The API reports a Domain-Guardian block as HTTP 403 with
`CodeDomainGuardBlocked`; versions before 1.14.0 sent HTTP 500 on the DNS record
and DNSSEC endpoints. `IsRetryable` recognises both.

```go
for attempt := 0; attempt < 5; attempt++ {
	_, err = client.AddRecord(ctx, record)
	if err == nil || !regfishapi.IsRetryable(err) {
		break
	}
	wait := time.Duration(1<<attempt) * time.Second
	if after, ok := regfishapi.RetryAfter(err); ok {
		wait = after
	}
	time.Sleep(wait)
}
```

Whether a repetition is **safe** is a different question. A create or an order
whose answer was lost may have taken effect:

- A repeated `AddRecord` fails with `CodeResourceRecordAlreadyExists`; after a
  retry that means the first attempt succeeded.
  [`resilient-writer`](examples/resilient-writer) shows how to handle it.
- **Never retry `CreateCertificate` blindly.** The order is placed with the CA
  and billed at once, the API has no idempotency key, and a second call places
  and bills a second order. Look for the order with `ListCertificates` first.
- `RequestAuthinfoByDomain` and `PutNameserversByDomain` have daily budgets. A
  refused request does not count, an issued code and a changed delegation do,
  also when the answer was lost.

`IsPermanent` is the opposite, one-directional test: true means no retry can
clear the refusal, false only "not known to be permanent".

### API keys and permissions

A key is one of three kinds, and `TokenInfo.Kind` is the only safe way to tell
them apart:

| Kind | `permissions` on the wire | Meaning |
| --- | --- | --- |
| `KeyKindLegacy` | `null` | Created before RBAC, full access |
| `KeyKindRBAC` | `[...]`, possibly `[]` | Exactly the listed permissions; `[]` means none |
| `KeyKindCapability` | `null`, plus a `scope` | Reserved: limited to a fixed set of operations whatever its permissions |

`null` and `[]` mean opposite things, and a capability-scoped key looks like a
legacy key if you only read `Permissions`. Use `Permits`, which returns a
tri-state and is scope-aware:

```go
info, err := client.GetTokenInfo(ctx)
switch info.Permits(regfishapi.PermissionDNSWrite) {
case regfishapi.DecisionAllowed: // probably fine
case regfishapi.DecisionDenied:  // will be refused
case regfishapi.DecisionUnknown: // scope-bound key; permissions do not describe it
}
```

Check the key once at startup, so an under-scoped key fails the deploy instead
of the first write hours later:

```go
report, err := client.CheckPermissions(ctx,
	regfishapi.PermissionDNSRead, regfishapi.PermissionDNSWrite)
if err != nil {
	log.Fatal(err)
}
if !report.Satisfied() {
	log.Fatal(report) // "regfish API key kAbC [rbac]: missing dns:write"
}
```

Gate on `Satisfied()`, not on `len(report.Missing)`: a capability-scoped
credential has no *missing* permissions and still cannot do the work, so those
land in `report.Undetermined` and a `Missing`-only check would wave it through.

**The library never refuses a call on its own.** It keeps no copy of the
server's operation-to-permission table, so it can never deny something the
server would have allowed, and it cannot go stale when regfish adds an
endpoint. `CheckPermissions` and `Permits` are advisory diagnostics; the API
remains the only authority. A clean report is not a promise either: it cannot
see Domain-Guardian rules, domain ownership, plan entitlements or quotas.

`TokenInfo.TokenKind` tells a regfish API key (`api_key`) from an OAuth access
token (`oauth`). For OAuth tokens `TokenInfo.Audience` names the resource the
token was issued for; a resource server must reject tokens minted for anything
else.

To rehydrate cached token metadata, use `ParseTokenInfo` rather than
`json.Unmarshal`: a payload that lost its `permissions` member would otherwise
decode to a nil slice and read as a legacy key with full access.

## Coverage

39 of the 47 operations of API version 1.14.0 are implemented. Not yet covered:
`CheckDomainAvailability`, `PrepareOrder`, `SearchHelp`, the DNS return from
external nameservers (`GetDnsReturnByDomain`, `StartDnsReturnByDomain`,
`UpdateDnsReturnByDomain`, `CancelDnsReturnByDomain`) and
`ListWebForwardsByDomain`; `RequestContext` reaches them meanwhile. Every method takes a `context.Context` as its first
argument.

The **Permission** column is what to pass to `CheckPermissions`. It is
documentation, not enforcement: the library never consults it, so it cannot
cause a request to be refused. It mirrors the server's mapping as of API
version 1.14.0; `/meta/token` and the dash are authoritative. Note
that read and write do not split the way the method names suggest:
`DownloadCertificate` needs `tls:read`, and every hosting method needs
`hosting:read`.

The **operationId** column matters when handling denials: `DeniedOperation`
returns the API's operationId, which differs from the Go method name in one
case (`ListRecordsByDomain` → `GetRecordsByDomain`).

### Meta

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `GetTokenInfo` | `GET /meta/token` | `GetTokenInfo` | any valid key |
| `CheckPermissions` | `GET /meta/token` | `GetTokenInfo` | any valid key |
| `DownloadOpenAPISpec` | `GET /openapi.yaml` | `DownloadOpenAPISpec` | any customer key |

### Domains

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `ListDomains` | `GET /domains` | `ListDomains` | `domain:read` |
| `GetDomainByName` | `GET /domains/{domain}` | `GetDomainByName` | `domain:read` |
| `GetNameserversByDomain` | `GET /domains/{domain}/nameservers` | `GetNameserversByDomain` | `domain:read` |
| `PutNameserversByDomain` | `PUT /domains/{domain}/nameservers` | `PutNameserversByDomain` | `domain:write` |
| `RequestAuthinfoByDomain` | `POST /domains/{domain}/authinfo` | `RequestAuthinfoByDomain` | `domain:write` |

### DNS records

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `ListRecordsByDomain` | `GET /dns/{domain}/rr` | `GetRecordsByDomain` | `dns:read` |
| `GetRecordByRRID` | `GET /dns/rr/{rrid}` | `GetRecordByRRID` | `dns:read` |
| `AddRecord` | `POST /dns/rr` | `AddRecord` | `dns:write` |
| `PatchRecord` | `PATCH /dns/rr` | `PatchRecord` | `dns:write` |
| `PatchRecordByRRID` | `PATCH /dns/rr/{rrid}` | `PatchRecordByRRID` | `dns:write` |
| `DeleteRecordByRRID` | `DELETE /dns/rr/{rrid}` | `DeleteRecordByRRID` | `dns:write` |

Names are fully qualified and end with a period, in requests and responses
alike; the API returns the zone apex as `example.com.`, not as `@`.
`AddRecord` detects the zone from the record's `Name`. `PatchRecord` matches
an existing record by name and type (and, for every type except `A` and
`AAAA`, by its current data, for SRV, CAA and TLSA by every field) and
requires a unique match, so it can change TTL, annotation, an MX priority and
an address, but no other value; use `PatchRecordByRRID` for that and to change
a record's name or type. Both patch methods turn a record regfish manages into
a manual one. `ListRecordsByDomain` does not include `NS` records;
`GetDNSZoneByDomain` does.

### DNS zones

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `ListDNSZones` | `GET /dns/zones` | `ListDNSZones` | `dns:read` |
| `GetDNSZoneByDomain` | `GET /dns/zones/{domain}` | `GetDNSZoneByDomain` | `dns:read` |
| `ExportDNSZoneBindByDomain` | `GET /dns/zones/{domain}/export` | `ExportDNSZoneBindByDomain` | `dns:read` |

### DNSSEC

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `GetDNSSECByDomain` | `GET /dns/{domain}/dnssec` | `GetDNSSECByDomain` | `dns:read` |
| `PutDNSSECByDomain` | `PUT /dns/{domain}/dnssec` | `PutDNSSECByDomain` | `dns:write` |
| `CancelDNSSECByDomain` | `POST /dns/{domain}/dnssec/cancel` | `CancelDNSSECByDomain` | `dns:write` |
| `VerifyDNSSECByDomain` | `POST /dns/{domain}/dnssec/verify` | `VerifyDNSSECByDomain` | `dns:write` |
| `ListDNSSECJobsByDomain` | `GET /dns/{domain}/dnssec/jobs` | `ListDNSSECJobsByDomain` | `dns:read` |

### Hosting (read-only)

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `ListHostingPackages` | `GET /hosting/packages` | `ListHostingPackages` | `hosting:read` |
| `GetHostingPackage` | `GET /hosting/packages/{id}` | `GetHostingPackage` | `hosting:read` |
| `ListHostingAliases` | `GET /hosting/packages/{id}/aliases` | `ListHostingAliases` | `hosting:read` |
| `ListHostingDatabases` | `GET /hosting/packages/{id}/databases` | `ListHostingDatabases` | `hosting:read` |

### TLS

| Method | Endpoint | operationId | Permission |
| --- | --- | --- | --- |
| `ListTLSProducts` | `GET /tls/products` | `ListTLSProducts` | `tls:read` |
| `ListCertificates` | `GET /tls/certificate` | `ListCertificates` | `tls:read` |
| `CreateCertificate` | `POST /tls/certificate` | `CreateCertificate` | `tls:write` |
| `GetCertificateByID` | `GET /tls/certificate/{id}` | `GetCertificateByID` | `tls:read` |
| `CompleteCertificate` | `POST /tls/certificate/{id}/complete` | `CompleteCertificate` | `tls:write` |
| `CancelCertificate` | `POST /tls/certificate/{id}/cancel` | `CancelCertificate` | `tls:write` |
| `RevokeCertificate` | `POST /tls/certificate/{id}/revoke` | `RevokeCertificate` | `tls:write` |
| `CancelIssuedCertificateOrder` | `POST /tls/certificate/{id}/order-cancel` | `CancelIssuedCertificateOrder` | `tls:write` |
| `ReissueCertificate` | `POST /tls/certificate/{id}/reissue` | `ReissueCertificate` | `tls:write` |
| `DownloadCertificate` | `GET /tls/certificate/{id}/download/{format}` | `DownloadCertificate` | `tls:read` |
| `ListOrganizations` | `GET /tls/organization` | `ListOrganizations` | `tls:read` |
| `CreateOrganization` | `POST /tls/organization` | `CreateOrganization` | `tls:write` |
| `GetOrganizationByID` | `GET /tls/organization/{id}` | `GetOrganizationByID` | `tls:read` |
| `PatchOrganizationByID` | `PATCH /tls/organization/{id}` | `PatchOrganizationByID` | `tls:write` |

## Migration from v0.1.1

The previous methods still work and delegate to the new ones, but they are
deprecated because they cannot be cancelled:

| Deprecated | Replacement |
| --- | --- |
| `GetRecord(rrid)` | `GetRecordByRRID(ctx, rrid)` |
| `CreateRecord(rec)` | `AddRecord(ctx, rec)` |
| `UpdateRecord(rec)` | `PatchRecord(ctx, rec)` |
| `UpdateRecordById(rrid, rec)` | `PatchRecordByRRID(ctx, rrid, rec)` |
| `DeleteRecord(rrid)` | `DeleteRecordByRRID(ctx, rrid)` |
| `GetRecordsByDomain(domain)` | `ListRecordsByDomain(ctx, domain)` |
| `Request(...)` | `RequestContext(ctx, ...)` |

Behavioural changes to be aware of (this is not a drop-in no-op):

- Failed requests now return `*APIError` with the API's error code and message
  instead of a bare `request failed with status code N`. Code that matched on
  the old error string will not match any more.
- `NewClient` sets a **60 second timeout** on its default HTTP client, where v0
  had none. Calls that previously hung indefinitely now fail; pass
  `WithHTTPClient(&http.Client{})` to restore the old behaviour.
- Write payloads no longer carry `id`, and `Record` gained four read-only
  response fields (`Auto`, `Active`, `TSCreated`, `TSUpdated`), which changes
  what `json.Marshal` of a `Record` produces.

Changes between later versions are listed in [CHANGELOG.md](CHANGELOG.md).

## Testing

Unit tests run against a stub server and need no credentials:

```bash
go test ./...
```

The integration tests talk to the live API and create, update and delete a real
DNS record on the domain you point them at:

```bash
RF_API_KEY=... RF_TEST_DOMAIN=example.com go test -tags integration -v
```

`RF_API_BASE_URL` overrides the endpoint. Subtests whose permission the key does
not hold are skipped rather than failed, so a least-privilege RBAC key reports
honestly instead of looking like a library regression.
