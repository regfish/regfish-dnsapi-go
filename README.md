# regfish DNS & TLS API Go Client

[![Go Reference](https://pkg.go.dev/badge/github.com/regfish/regfish-dnsapi-go.svg)](https://pkg.go.dev/github.com/regfish/regfish-dnsapi-go)

Go client for the regfish API v1 — domains, DNS records and zones, DNSSEC,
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

### Error handling

Every failed call returns an `*APIError` carrying the HTTP status as well as
the regfish error code and message:

```go
_, err := client.AddRecord(ctx, record)
switch {
case regfishapi.ErrorCode(err) == regfishapi.CodeResourceRecordAlreadyExists:
	// record with this name/type/data already exists
case regfishapi.IsForbidden(err):
	// key lacks the permission, or the Domain-Guardian blocked the write
case regfishapi.IsRateLimited(err):
	// daily limit reached
case err != nil:
	log.Fatal(err)
}
```

`GetTokenInfo` reports which permissions the key was granted:

```go
info, _ := client.GetTokenInfo(ctx)
if !info.HasPermission(regfishapi.PermissionDNSWrite) {
	log.Fatal("this key cannot write DNS records")
}
```

## Coverage

All v1 operations are implemented. Every method takes a `context.Context` as
its first argument.

### Meta

| Method | Endpoint |
| --- | --- |
| `GetTokenInfo` | `GET /meta/token` |
| `DownloadOpenAPISpec` | `GET /openapi.yaml` |

### Domains

| Method | Endpoint |
| --- | --- |
| `ListDomains` | `GET /domains` |
| `GetDomainByName` | `GET /domains/{domain}` |
| `GetNameserversByDomain` | `GET /domains/{domain}/nameservers` |
| `PutNameserversByDomain` | `PUT /domains/{domain}/nameservers` |
| `RequestAuthinfoByDomain` | `POST /domains/{domain}/authinfo` |

### DNS records

| Method | Endpoint |
| --- | --- |
| `ListRecordsByDomain` | `GET /dns/{domain}/rr` |
| `GetRecordByRRID` | `GET /dns/rr/{rrid}` |
| `AddRecord` | `POST /dns/rr` |
| `PatchRecord` | `PATCH /dns/rr` |
| `PatchRecordByRRID` | `PATCH /dns/rr/{rrid}` |
| `DeleteRecordByRRID` | `DELETE /dns/rr/{rrid}` |

`AddRecord` detects the zone from the record's fully qualified `Name`.
`PatchRecord` matches an existing record by name and type — and, for every
type except `A` and `AAAA`, by its current data — and requires a unique match;
use `PatchRecordByRRID` to change a record's name or type. `ListRecordsByDomain`
does not include `NS` records; `GetDNSZoneByDomain` does.

### DNS zones

| Method | Endpoint |
| --- | --- |
| `ListDNSZones` | `GET /dns/zones` |
| `GetDNSZoneByDomain` | `GET /dns/zones/{domain}` |
| `ExportDNSZoneBindByDomain` | `GET /dns/zones/{domain}/export` |

### DNSSEC

| Method | Endpoint |
| --- | --- |
| `GetDNSSECByDomain` | `GET /dns/{domain}/dnssec` |
| `PutDNSSECByDomain` | `PUT /dns/{domain}/dnssec` |
| `CancelDNSSECByDomain` | `POST /dns/{domain}/dnssec/cancel` |
| `VerifyDNSSECByDomain` | `POST /dns/{domain}/dnssec/verify` |
| `ListDNSSECJobsByDomain` | `GET /dns/{domain}/dnssec/jobs` |

### Hosting (read-only)

| Method | Endpoint |
| --- | --- |
| `ListHostingPackages` | `GET /hosting/packages` |
| `GetHostingPackage` | `GET /hosting/packages/{id}` |
| `ListHostingAliases` | `GET /hosting/packages/{id}/aliases` |
| `ListHostingDatabases` | `GET /hosting/packages/{id}/databases` |

### TLS

| Method | Endpoint |
| --- | --- |
| `ListTLSProducts` | `GET /tls/products` |
| `ListCertificates` | `GET /tls/certificate` |
| `CreateCertificate` | `POST /tls/certificate` |
| `GetCertificateByID` | `GET /tls/certificate/{id}` |
| `CompleteCertificate` | `POST /tls/certificate/{id}/complete` |
| `CancelCertificate` | `POST /tls/certificate/{id}/cancel` |
| `RevokeCertificate` | `POST /tls/certificate/{id}/revoke` |
| `CancelIssuedCertificateOrder` | `POST /tls/certificate/{id}/order-cancel` |
| `ReissueCertificate` | `POST /tls/certificate/{id}/reissue` |
| `DownloadCertificate` | `GET /tls/certificate/{id}/download/{format}` |
| `ListOrganizations` | `GET /tls/organization` |
| `CreateOrganization` | `POST /tls/organization` |
| `GetOrganizationByID` | `GET /tls/organization/{id}` |
| `PatchOrganizationByID` | `PATCH /tls/organization/{id}` |

## Migration from v0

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

Two behavioural changes to be aware of:

- Failed requests now return `*APIError` with the API's error code and message
  instead of a bare `request failed with status code N`.
- `NewClient` sets a 30 second timeout on its default HTTP client.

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

`RF_API_KEY` can also be placed in a `.env` file in this directory.
`RF_API_BASE_URL` overrides the endpoint.
