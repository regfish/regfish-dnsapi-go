# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-15

### Changed (read this before upgrading)

- **Blocked access is its own denial.** HTTP 403 with
  `CodeCustomerAccessBlocked` (21002) used to classify as `DenialPermission`,
  so `IsPermissionDenied` was true and the advice was to grant a permission. It
  is now `DenialAccessBlocked`: `IsPermissionDenied` is false, `IsPermanent`
  stays true. Unlike a locked account, blocked access refuses reads as well.

### Added

- `CodeCustomerAccessBlocked`, `DenialAccessBlocked` and
  `PermissionOrderPrepare`.
- The contract test runs against API version 1.14.0. Since that version a
  Domain-Guardian block is HTTP 403 with `CodeDomainGuardBlocked` on every
  endpoint; the earlier HTTP 500 is still recognised.

### Fixed

- The documentation said that refused requests use up the daily budgets of
  nameserver changes and auth codes. They do not; an issued code and a changed
  delegation do.

### Deprecated

- `DNSSECCapabilities.Provider`, `DNSSECJob.RegistryName` and
  `DNSSEC.LastRegistryName`: the API no longer sends them, the fields stay
  empty.
- `ScopeACMEDNSChallenge`, `CodeCloudflareImportRejected` and
  `CodeCloudflareImportUpstream`: reserved.

## [0.5.0] - 2026-12-15

### Changed (read this before upgrading)

- **A locked account is its own denial.** HTTP 403 with
  `CodeCustomerAccountLocked` (21001) used to classify as `DenialPermission`,
  so `IsPermissionDenied` was true and the advice was to grant a permission. It
  is now `DenialAccountLocked`: `IsPermissionDenied` is false, `IsPermanent`
  stays true.
- **The quota codes decide a quota denial whatever the status.** The daily
  budget of certificate orders (16011) arrives as HTTP 500 and was
  `DenialNone`; it is now `DenialQuota`.
- `RequestContext` refuses an endpoint that does not start with `/`
  (`ErrInvalidEndpoint`). Appended to the base URL as it was, `@other.example/x`
  turned the host of the request into `other.example`.
- A `Client` built without `NewClient` and without an HTTP client of its own
  uses a client with the 60 second timeout instead of `http.DefaultClient`,
  and sends the default User-Agent.
- `TLSCertificateDownload.Filename` is reduced to a plain file name; a name
  with a path, a directory reference or a control character becomes empty.

### Added

- `IsRetryable` reports whether a failure is transient: no answer, a 429 that
  is not a daily budget, an HTTP 500, 502, 503 or 504 that is not a
  Domain-Guardian block. Every 4xx is final.
- `APIError.Header`, `APIError.RetryAfter` and `RetryAfter`: the API sends
  `Retry-After` with the 429 of its throttle on failed sign-ins.
- `ZoneRecord` carries the SRV (`Weight`, `Port`) and TLSA (`Usage`,
  `Selector`, `MatchingType`) fields. `GetDNSZoneByDomain` dropped them.
- `TokenInfo.TokenKind` and `TokenInfo.Audience`, with `TokenKindAPIKey` and
  `TokenKindOAuth`.
- Error codes of API version 1.12.0: 16008 to 16011, 18008 to 18014, 20001 to
  20004, 21001, 22001 and 22002.
- Printing a `Client` with the `fmt` verbs shows the API key only as its last
  four characters.
- A contract test holds the client against a copy of the OpenAPI
  specification in `testdata/`.

### Fixed

- Documentation: names in responses are fully qualified, the zone apex
  included (`example.com.`, not `@`); what `PatchRecord` can and cannot
  change; the 99 day limit of certificate orders from 15 February 2027 and of
  reissues from 1 March 2027; renewal against reissue; discarding staged
  orders; product prices without SAN and wildcard surcharges; the nameserver
  budgets; operations the client does not cover yet.
- The README retry loop repeated 4xx refusals and suggested repeating
  certificate orders; it now uses `IsRetryable` and warns about operations
  that must not be repeated blindly.

### Deprecated

- `TokenInfo.HasPermission`. Use `Permits`, which is aware of scopes.

## [0.4.0] - 2026-12-15

### Security

- **Redirects are no longer followed.** `net/http` strips only the standard
  credential headers on a cross-host redirect, so a redirect answered by the
  API host would have carried `x-api-key` to the host it named. A 3xx answer is
  now returned as `*APIError`. This also applies to a client passed with
  `WithHTTPClient`, unless it sets `CheckRedirect` itself.
- **Response bodies are capped at 32 MiB.** A larger answer fails with
  `ErrResponseTooLarge` instead of being read into memory in full.

### Fixed

- `AddRecord`, `PatchRecord`, `PatchRecordByRRID` and `GetRecordByRRID` return
  `ErrIncompleteResponse` when the API reports success without the record or
  without its ID. Such an answer used to come back as a zero `Record` and a nil
  error. Callers that passed it on, for example to delete "the record just
  created", then worked with an empty name, type and value.

## [0.3.0] - 2026-11-30

### Added

- `Record` carries the fields of SRV records (`Weight`, `Port`) and TLSA
  records (`Usage`, `Selector`, `MatchingType`), with the constants
  `RecordTypeSRV` and `RecordTypeTLSA`. Both types could be read before, but
  their type-specific fields were dropped from responses and could not be sent,
  so neither type could be created or updated through this client.

## [0.2.0] - 2026-08-02

Covers the full v1 API and reworks the transport. The client previously
implemented 5 of the API's 39 operations.

### Changed (read this before upgrading)

- **Failed requests return `*APIError`** instead of a bare
  `request failed with status code N`. The error now carries the HTTP status,
  the regfish error code and the API's message. Code that matched on the old
  error string will no longer match.
- **`NewClient` sets a 60 second timeout** on its default HTTP client, where
  v0.1.1 set none at all. Calls that previously hung indefinitely now fail.
  Pass `WithHTTPClient(&http.Client{})` to restore the old behaviour.
- **Write payloads no longer carry `id`.** `Record.ID` was serialized as
  `"id": 0` into every create and update body; the API ignored it, but it was
  never part of the request schema.
- **`Record` gained four read-only response fields** (`Auto`, `Active`,
  `TSCreated`, `TSUpdated`) that the API always returned and the client
  discarded. This changes what `json.Marshal` of a `Record` produces.

### Added

- Full endpoint coverage: domains, DNS zones, DNSSEC, web hosting, TLS
  certificates and organizations, and the meta endpoints.
- `context.Context` on every method.
- Functional options: `WithBaseURL`, `WithHTTPClient`, `WithUserAgent`.
- `*APIError` with the `Code*` constants, plus `ErrorCode`, `StatusCode`,
  `IsNotFound`, `IsUnauthorized`, `IsForbidden`, `IsRateLimited`.
- Denial classification: `DenialOf`, `IsPermissionDenied`,
  `IsDomainGuardianBlocked`, `IsPermanent`, `MissingPermission`,
  `DeniedOperation` and `(*APIError).Reason`. The API refuses a call in six
  ways an HTTP status cannot tell apart, notably a Domain-Guardian block
  arrives as HTTP 500 with the same error code as a genuinely retryable fault.
- RBAC-aware key metadata: `TokenInfo.Kind` (legacy / RBAC / capability-scoped),
  `Permits`, `IsLegacy`, `IsScopeLimited`, `ScopeName`, `ParseTokenInfo` and the
  `Permission*` constants.
- `Client.CheckPermissions`, an opt-in startup diagnostic so an under-scoped key
  fails a deployment rather than the first write. It never gates a request: the
  client keeps no copy of the server's operation-to-permission table, so it can
  never refuse something the API would have allowed.
- `examples/` with runnable programs and a CI workflow.

### Fixed

- Path segments are escaped with `url.PathEscape`; a domain containing `/` or
  `..` could previously alter the request path.
- Bodyless requests no longer send `Content-Type: application/json`.
- `success: false` on an HTTP 200 is now treated as an error.

### Deprecated

Still working, now delegating to the context-aware methods:

| Deprecated | Replacement |
| --- | --- |
| `GetRecord` | `GetRecordByRRID` |
| `CreateRecord` | `AddRecord` |
| `UpdateRecord` | `PatchRecord` |
| `UpdateRecordById` | `PatchRecordByRRID` |
| `DeleteRecord` | `DeleteRecordByRRID` |
| `GetRecordsByDomain` | `ListRecordsByDomain` |
| `Request` | `RequestContext` |

### Removed

- `github.com/joho/godotenv` is no longer a module requirement. The integration
  tests read their configuration from the environment, so consumers no longer
  inherit the dependency.

## [0.1.1] - 2024-11-04

Initial published client: resource-record create, read, update and delete.

[0.6.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.6.0
[0.5.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.5.0
[0.4.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.4.0
[0.3.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.3.0
[0.2.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.2.0
[0.1.1]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.1.1
