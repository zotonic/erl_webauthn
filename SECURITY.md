# Security integration guide

## RP configuration

Choose the narrowest RP ID that covers the intended hosts. Configure exact
origins on the server. Never derive them from request headers. Check every
RP at startup and when reloading configuration. For example, with a local
suffix provider supplied by your application, use

```erlang
RP = #{rp_id => <<"example.org">>, rp_name => <<"Example">>,
       origins => [<<"https://login.example.org">>],
       is_public_suffix => fun my_suffix_provider:is_public_suffix/1},
ok = webauthn:validate_rp(RP).
```

The optional function takes the lowercase binary RP ID. Only `false` permits
issuance. A public suffix yields `{error, public_suffix}` during validation.
Exceptions and non-boolean results yield `{error, suffix_check_failed}`.
Both option generators repeat validation and return `{error, invalid_options}`
for invalid configuration. Registration also needs an RP name.

Keep the provider current, including private suffixes for shared hosting.
Without a provider, independently verify registrability and control of the
RP domain. Syntax and host matching alone cannot establish either. The
function stays out of ceremony state. Invalidate outstanding challenges
when changing RP or suffix policy.

## Input limits

Bound the encoded HTTP body and outer JSON depth before decoding. Reject
duplicate fields, malformed types and noncanonical base64url. Preserve
the decoded bytes of client data and authenticator data exactly. Limit
request rates and concurrent verifications. These local limits apply to
individual decoded inputs.

| Input | Limit |
| --- | --- |
| Client data JSON, attestation object, authenticator data, CBOR input | 64 KiB each |
| Client JSON and CBOR containers | 16 levels, 1,024 entries per container |
| Client JSON number | 128 bytes |
| RP ID or host | 253 bytes, 63 per DNS label |
| Origins | 1–32 entries, 267 bytes each |
| RP name, user name, display name | 1–256 UTF-8 bytes each |
| Raw challenge | 16–1,024 bytes, 32 generated |
| User handle | 1–64 bytes |
| Credential ID | 1–1,023 bytes |
| Allow or exclude list | 64 credentials |
| Transports per credential | 16 strings of 1–64 bytes each |
| Assertion signature | 1,024 bytes maximum |
| Client extension results | 64 top-level entries |

The verifier receives client extension results as an already decoded map.
Bound nested values and total size in the adapter. Forward the map even
under strict rejection. A client can omit unsigned results, so never
authorize based on their absence.

## Ceremony and storage

1. Authorize enrollment before creating registration options. Assign a
   stable random handle per account and RP without personal information.
   Use generic public failures to reduce account enumeration.
2. Keep the generated expectations server-side. Bind them to the session,
   ceremony, account when known and a short server-enforced expiry. Consume
   once atomically before verification. Browser timeouts and counters do
   not prevent replay.
3. On successful registration insert under a unique constraint on
   `(rp_id, credential_id)`. Reject collisions. Treat transport hints and
   the AAGUID as untrusted with none attestation.
4. For assertions load an active credential by RP and raw ID. Check the
   [verification outcome](README.md#authentication-decisions) before
   issuing a session. Only `{ok, Map}` permits ordinary success. A counter
   warning takes precedence over first UV. Resolve both when applicable.
   Require independent authorization of equivalent strength before setting
   `uv_initialized` for the first time after registration.
5. Commit accepted changes transactionally. Recheck ownership, active
   status and credential version with a lock or compare-and-swap. Fail
   stale updates safely. Persist the high-water signature counter and
   accepted backup state without replacing the stored key or lowering
   existing UV trust. Grant access only after the commit succeeds.
