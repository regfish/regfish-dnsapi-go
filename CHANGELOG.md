# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

### Changed — read this before upgrading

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
  ways an HTTP status cannot tell apart — notably, a Domain-Guardian block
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

## [0.1.1] - 2024

Initial published client: resource-record create, read, update and delete.

[0.4.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.4.0
[0.3.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.3.0
[0.2.0]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.2.0
[0.1.1]: https://github.com/regfish/regfish-dnsapi-go/releases/tag/v0.1.1
