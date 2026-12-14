# Cirreum.Authentication.SignedRequest Changelog

All notable changes to **Cirreum.Authentication.SignedRequest** are documented in this file.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) — [SemVer](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [1.1.9] - 2026-12-14

### Updated

- Updated NuGet packages (.NET 10.0.16 security servicing wave).

## [1.1.8] - 2026-11-29

### Updated

- Updated NuGet packages (.NET 10.0.15 servicing wave).

## [1.1.7] - 2026-10-26

### Updated

- **`Cirreum.Domain`** — `5.1.0` → `5.1.1` (re-pinned against `Cirreum.Contracts` 6.2.0, host invocations). Where referenced, **`Cirreum.Messaging.Distributed`** — `2.0.6` → `2.1.0` (envelope `Subject`).

## [1.1.6] - 2026-10-25

### Updated

- Updated NuGet packages.

## [1.1.5] - 2026-08-29

### Updated

- Updated NuGet packages.

## [1.1.4] - 2026-08-25

### Updated

- Updated NuGet packages.

## [1.1.3] - 2026-08-24

### Updated

- Updated NuGet packages.

## [1.1.2] - 2026-08-20

### Updated

- Updated NuGet packages.

## [1.1.1] - 2026-08-19

### Updated

- Updated NuGet packages.

## [1.1.0] - 2026-08-17

### Added

- **Declares `SubjectKind.Machine`.** RFC 9421 message signatures authenticate a calling service
  by key pair, with no human subject. `AddSignedRequest<T>(...)` registers and declares the
  scheme through `IAuthenticationBuilder.AddScheme` (the registration funnel,
  `Cirreum.AuthenticationProvider` 3.0.1) — this scheme composes through its verb and has no
  configured instances to register from.

### Updated

- Updated NuGet packages.

## [1.0.11] - 2026-08-04

### Updated

- Updated NuGet packages (Cirreum spine 4.2.0 wave: `Cirreum.Contracts` 4.2.0 / `Cirreum.Domain` 4.2.0 and current patch releases).

## [1.0.10] - 2026-07-31

### Updated

- Updated NuGet packages (Cirreum spine 4.0.1 wave: `Cirreum.Contracts` 4.0.1 / `Cirreum.Domain` 4.0.1 / `Cirreum.Kernel` 2.0.1 / `Cirreum.AuthenticationProvider` 2.0.3).

## [1.0.9] - 2026-07-29

### Updated

- Updated NuGet packages.

## [1.0.8] - 2026-07-27

### Fixed

- **A signing credential declaring a blank `Audience` is now refused with a diagnostic instead of
  silently never matching.** `null` is the sentinel for "no explicit audience binding", so `""` said
  the credential *was* bound while naming nothing to bind to — and the comparison then matched only
  a request carrying an explicitly empty `tag`, which no ordinary caller sends. The credential
  rejected everyone, surfacing as an unexplained signature failure. The operator now gets a warning
  naming the credential and the fix.

## [1.0.7] - 2026-07-24

### Updated

- Updated NuGet packages.

## [1.0.6] - 2026-07-20

### Updated

- Updated NuGet packages.

## [1.0.5] - 2026-07-19

### Updated

- Updated NuGet packages.

## [1.0.1] - 2026-07-04

### Updated

- Updated NuGet packages.

## [1.0.0] - 2026-07-03

### Added

- Initial release. Cirreum.Authentication.SignedRequest is the SignedRequest authentication scheme of the Cirreum framework, established as part of the **Cirreum 1.0 Foundation Reset** wave.
- **Renamed and re-homed from the deprecated `Cirreum.Authorization.SignedRequest`** under the Three Security Pillars separation.
- **SignedRequest scheme content absorbed from former `Cirreum.AuthorizationProvider.SignedRequest`**:
  - `ISignedRequestClientResolver`, `SignedRequestClient`, `StoredSigningCredential`
  - `SignedRequestContext`, `SignedRequestValidationResult`, `SignatureFailureType`
  - `ISignatureValidator` + `DefaultSignatureValidator`
  - `ISignatureValidationEvents` + contexts + `NullSignatureValidationEvents`
  - `SignatureValidationOptions`, `SignatureVersions`, `SignedRequestDefaults`
  - `DynamicSignedRequestClientResolver`
- **`ISignedRequestAlgorithm` / `ISignedRequestAlgorithmResolver`** — the pluggable signing/verification seam, defined in the dependency-free `Cirreum.SignedRequest` package so the server scheme and the client SDK build against one source of truth:
  - `HmacSha256SignedRequestAlgorithm` implements the contract (`"hmac-sha256"`).
  - `SignedRequestAlgorithmResolver` resolves algorithms by canonical identifier.
  - Apps can register additional `ISignedRequestAlgorithm` implementations via DI (Ed25519, future post-quantum).
- **NEW — `SignedRequestAuthenticationSchemeSelector`** implements `ISchemeSelector` with `SchemeCategory.Machine`. Probes inbound requests for the configured signature headers and routes to the SignedRequest scheme.
- **NEW — `AddSignedRequest<TClientResolver>(...)` composition verb** on `IAuthenticationBuilder`, the app-facing entry point (composed inside `AddAuthentication(...)`; not auto-registered by the umbrella package). **Code-first — no appsettings section or registrar** (in the Cirreum provider model an appsettings section and a registrar are a matched pair, and SignedRequest has no per-instance data):
  - The client resolver is a **required type parameter** — it is the sole source of signing credentials (unlike ApiKey, where a resolver is additive on top of appsettings clients).
  - `SignedRequestOptions.ConfigureValidation(v => …)` tunes `SignatureValidationOptions` in code; apps wanting config-driven tuning bind their own configuration there.
  - `SignedRequestSchemes.Default` (`"SignedRequest"`) — the policy-facing scheme constant.
  - Supersedes the interim `AddDynamicSignedRequest<T>` verb and removes the foundation-reset-era `SignedRequestAuthenticationRegistrar` + `SignedRequestAuthenticationSettings` / `SignedRequestAuthenticationInstanceSettings` (migration artifacts — the original scheme was code-composed, which this restores).

### Migration

Apps consuming `Cirreum.Authorization.SignedRequest` migrate by installing `Cirreum.Authentication.SignedRequest` and switching their composition root from `AddAuthorization(authz => authz.AddSignedRequest<MyResolver>(...))` to `AddAuthentication(auth => auth.AddSignedRequest<MyResolver>(...))`. **This is a breaking protocol change, not just a rename** — the wire format is now RFC 9421 / RFC 9530 (the legacy `X-Client-Id` / `X-Timestamp` / `X-Signature` custom-header envelope is gone), so the signer and verifier must upgrade together. See [`docs/MIGRATION-v1.md`](MIGRATION-v1.md).
