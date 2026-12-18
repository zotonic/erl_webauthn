# erl_webauthn

Standalone Erlang/OTP 27+ library with no external dependencies.

Run `make` to compile with rebar3 and `make test` to run EUnit.
Use `make check` for EUnit, both [browser suites](#browser-integration-tests)
and Dialyzer. Run `make docs` to generate the API documentation and guides
in `doc/`.

Read the [security integration guide](SECURITY.md) before deploying.

[GitHub Actions](https://github.com/zotonic/erl_webauthn/actions/workflows/ci.yml) runs EUnit and the headless Chrome
and Firefox suites on OTP 27, 28 and 29 for every pull request and push to
`main`, including merges. OTP 29 also runs Dialyzer. Real-device checks
remain manual.

## Upgrading existing integrations

* High-level results now use `authenticator_extensions` in place of
  `extensions`. It defaults to `undefined`. See [Extension policy](#extension-policy).
* Check existing RP configuration with `webauthn:validate_rp/1` and review
  the [input limits](SECURITY.md#input-limits). Unknown RP keys are rejected.

* Discard outstanding challenges from earlier versions. Both verifiers
  require the original server-generated `ceremony` in the saved state.
* Credentials now require `type` (the binary `<<"public-key">>`), `rp_id`,
  `user_handle` and a boolean `uv_initialized`. Recover the account and RP
  from trusted storage. Initialize UV from the original registration flag
  only if reliably recorded. Otherwise use `false` and require additional
  authorization before establishing trust. Never infer trust from the
  latest assertion alone.
* Match all four authentication outcomes described below. In particular,
  reporting a counter anomaly no longer returns `{ok, Map}`.

## Browser integration tests

Run from the project root with Node.js 22+ and a recent Chrome or Chromium
supporting the WebAuthn JSON conversion methods. No npm install is needed.

```sh
make chrome
```

The runner uses Google Chrome in `/Applications` on macOS and `chromium`
on PATH elsewhere. Set `CHROME_BIN` to select another executable. The
browser tests run separately from EUnit and exit nonzero on failure.

The runner launches headless Chrome with a temporary profile, serves an
empty page on a random loopback port and creates a virtual CTAP2 platform
authenticator through a private DevTools pipe. The Erlang test process
generates the options and verifies the browser's serialized responses.

Chrome runs ES256 (-7), RS256 (-257) and Ed25519 (-8), each with
a fresh virtual authenticator. Registration offers only the algorithm being
tested. Both Chrome's reported public key algorithm and the COSE algorithm
verified by Erlang must match. A browser without support for any of these algorithms
fails the run.

Each run registers a discoverable credential, checks duplicate exclusion,
then signs in with and without a credential allowlist. It checks counter
advancement and rejection of a repeated counter, a mismatched challenge,
missing user verification and an invalid signature. All three algorithms also
exercise transport hints, ceremony binding, counter reporting and first UV
after registration without UV. The test simulates the application's
independent authorization between two signed assertions. The runner discards
each authenticator after its suite and removes the temporary profile on exit.

Each algorithm also runs on a virtual USB key with an allowlist and on a
backup-eligible authenticator. The latter starts unbacked and changes its
backup state before signing. These tests exercise the signed flags without
transferring key material between devices. The full suite includes resource
limits, Chrome's `credProps` output and the in-memory lifecycle harness.

Run the additional Firefox ES256 test with a recent Firefox installation.
It uses Firefox's built-in Marionette driver on loopback with a temporary
profile and a virtual USB authenticator. Set `FIREFOX_BIN` to override the
executable. Both runners check challenge mismatch and signature tampering.

```sh
make firefox
```

EUnit includes seeded parser properties and concurrent lifecycle tests.
To compile and run EUnit and both browsers against local OTP installations
with separate build directories, run

```sh
TEST_FIREFOX=1 sh test/otp-matrix.sh ~/erlang/27.2 ~/erlang/28.5 ~/erlang/29.0
```

Omit `TEST_FIREFOX=1` for the Chrome-only matrix.

### Optional real-device checks

These commands start visible Chrome and **create a real localhost credential**
for a test user named Alice. Use a dedicated test device or provider, select
the newly created credential for sign-in and remove it afterward. The temporary
browser profile is deleted automatically. Credentials on a device or in a
sync service can survive that cleanup.

```sh
node test/browser/run.mjs physical
node test/browser/run.mjs synced
```

Both modes require ES256 and user verification. The physical profile requests
a cross-platform key and signs in with an allowlist. The synced profile
requests a discoverable credential and checks signed backup eligibility and
backup state. A passing result alone cannot establish cross-device replication.

## Generate ceremony options

Use the same relying-party configuration for both ceremonies. The second
argument contains server-selected options. Use a stable, opaque user handle
of 1–64 bytes per account and RP. Credential IDs and handles are raw bytes.

```erlang
RP = #{rp_id => <<"example.org">>, rp_name => <<"Example">>,
       origins => [<<"https://login.example.org">>]},
User = #{user_handle => OwnerHandle, name => <<"alice">>,
         display_name => <<"Alice">>, exclude_credentials => ExistingIds},
{ok, Creation, RegistrationState} = webauthn:registration_options(RP, User).

%% For discoverable sign-in the account is initially unknown.
{ok, Request, AuthenticationState} = webauthn:authentication_options(RP, #{}).

%% Alternatively, restrict the request to a known account.
{ok, Restricted, RestrictedState} = webauthn:authentication_options(RP, #{
    user_handle => OwnerHandle, allow_credentials => ExistingIds
}).
```

Each call returns `{ok, PublicKey, Expected}` or `{error, Reason}`.
Send only `json:encode(PublicKey)` to the browser. The public map contains
the [WebAuthn JSON options](https://www.w3.org/TR/webauthn-3/#dom-publickeycredential-parsecreationoptionsfromjson)
with unpadded base64url strings for binary fields. In browsers supporting the
JSON conversion methods, use the matching call for the current ceremony.

```js
const create = options => navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)
});

const get = options => navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)
});
```

Keep `Expected` on the server with the session, ceremony, expiry and account
when known. Each call generates a fresh 32-byte challenge. Consume the state
once and pass it unchanged as the final argument to `verify_registration/2`
or `verify_authentication/3`. The state includes the ceremony and, for
registration, the authorized account's user handle. Never rebuild this
state from the browser response.

Both generators default to `user_verification => required` and a browser
timeout hint of `60000` milliseconds. Set `timeout` independently of the
server-side expiry. Unknown keys in the second argument are rejected.

* Registration requires `rp_name`, `user_handle`, `name` and `display_name`.
  It requests `none` attestation. The default `algorithms` list is
  `[-7, -257]`. To enable Ed25519, set e.g. `algorithms => [-7, -8, -19, -257]`.
  Use a nonempty list of distinct supported IDs in preference order.
  Check Ed25519 support in the deployed OTP crypto provider before offering it.
  The default `resident_key` is `required` for discoverable credentials.
  Both `resident_key` and `user_verification` also accept `preferred` or
  `discouraged`. Use `exclude_credentials` for existing credential IDs.
* Authentication accepts `user_handle`, `allow_credentials` and
  `counter_policy` as described below. An empty list leaves the credential
  selection unrestricted. The authentication handle and counter policy stay
  on the server.

Both credential lists accept raw IDs or records with `credential_id` and
optional `transports`. Only the ID, public-key type and nonempty transport
hints are sent in descriptors. Use records belonging to the intended owner
and RP. The authentication verifier checks the original IDs independently
of transport hints.

## Extension policy

Set `extension_policy` in the second argument of either options generator.
The policy stays in server state. The generators request no extensions.
Pass the browser's decoded `credential.toJSON().clientExtensionResults` as
`client_extensions` in either response map. An absent field defaults to
`#{}`, so dropping it in an adapter prevents detection of client outputs.

| Policy | High-level verification |
| --- | --- |
| `ignore` (default) | Discard both kinds of output after structural checks. |
| `reject` | Return `{error, unexpected_extensions}` for a nonempty client map or any authenticator extension section, even an empty map. |
| `return_authenticator` | Return the decoded authenticator map as `authenticator_extensions` when present. |

Otherwise `authenticator_extensions` is `undefined`. The low-level parser
retains its raw `extensions` field. Client outputs are unsigned and never
returned. Assertions cover authenticator outputs with their signature.
None attestation provides no such assurance at registration. The library
implements no extension-specific semantics.

## Registration with none attestation

Use `webauthn:verify_registration/2` for an explicit registration requested
with `attestation: "none"`. Decode the browser's base64url fields to bytes
before building the response. Take the type and raw ID from the credential,
and the client JSON and attestation object from its response.

```erlang
Response = #{client_extensions => ClientExtensionResults,
             type => Type, raw_id => RawId,
             client_data_json => ClientDataJSON,
             attestation_object => AttestationObject, transports => Transports},
Result = webauthn:verify_registration(Response, RegistrationState).
```

Pass the browser's `response.getTransports()` strings as UTF-8 binaries
or omit `transports` when unavailable. The library stores up to 16 nonempty
strings of at most 64 bytes each. These are untrusted routing hints.

The saved state binds the exact algorithms offered in `pubKeyCredParams`. User presence is mandatory.
User verification defaults to `required`. The explicit policies `preferred`
and `discouraged` allow an unset UV flag. Conditional creation is unsupported.

The verifier checks for a public-key credential, a case-sensitive `none`
format and an empty attestation statement. It verifies the client data,
RP ID hash, flags, raw credential ID and COSE key. It returns
`{error, Reason}` or `{ok, Credential}`. The credential includes
`type`, `rp_id`, `user_handle`, `transports`, `uv_initialized`,
`credential_id`, `credential_public_key_cbor`, `algorithm`, `sign_count`,
`backup_eligible`, `backup_state`, `user_verified`, `aaguid` and
`authenticator_extensions`.

[None attestation](https://www.w3.org/TR/webauthn-3/#sctn-none-attestation)
provides no signed proof of authenticator provenance or private-key possession.
Treat the AAGUID as untrusted. Authorize enrollment for the account before
issuing the challenge. Enforce expiry and single use, then atomically insert
the credential under that account with a unique constraint on RP ID and
credential ID. Reject collisions without replacing an existing credential.
Use the stored CBOR bytes to load the key for subsequent authentication.

## Authentication assertions

Use `webauthn:verify_authentication(Response, Stored, Expected)` for a
[WebAuthn assertion](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).
Decode the browser's base64url fields to raw bytes. Preserve the exact
authenticator data and client JSON bytes for signature verification.

```erlang
Response = #{client_extensions => ClientExtensionResults,
             type => Type, raw_id => RawId, user_handle => ReturnedHandle,
             client_data_json => ClientDataJSON,
             authenticator_data => AuthenticatorData, signature => Signature},
Result = webauthn:verify_authentication(Response, Stored, AuthenticationState).
```

Look up an active credential by RP ID and raw ID. Use the registration
result with the current stored counter and the account's original opaque
user handle (1–64 bytes). Obtain both from trusted storage. Bind the
challenge to the session, expire it and consume it atomically, even for
credentials whose counter stays at zero.

* For username-less sign-in, omit `user_handle` from `Expected`. The
  response must provide the stored owner's handle.
* If the account was identified before the request, include its handle in
  `Expected`. The response handle may then be absent, null or undefined.
  Any supplied handle must match the owner.
* If the request restricted credentials, include the original list of raw
  IDs as `allow_credentials` in `Expected`. An empty or omitted list allows
  any credential satisfying the account checks.

Presence is mandatory and verification defaults to required. The stored
algorithm must agree with the COSE key. Backup eligibility must stay fixed.
The signed backup state may change.

### Authentication decisions

| Return value | Application action |
| --- | --- |
| `{ok, Map}` | Apply account policy and persist accepted changes. |
| `{uv_initialization_required, Map}` | Require an independent factor before initializing UV trust. |
| `{counter_anomaly, Map}` | Resolve the counter warning before considering access. |
| `{error, Reason}` | Deny access and leave the credential unchanged. |

All three maps include the credential ID and owner handle, UV and backup
flags, extension outputs and counter information. Only the first outcome
is ordinary success.

### User verification trust

Registration sets `uv_initialized` from the registration UV flag.
An assertion reports `user_verified` for that ceremony, retains the
previous `uv_initialized` and sets `uv_trusted` only if both are true.
Use `uv_trusted` when deciding whether UV counts as an authentication
factor. Under preferred or discouraged verification an ordinary success
can have `uv_trusted => false`.

The first verified assertion for an uninitialized credential cannot itself
establish trust. After a successful independent factor equivalent to UV,
the application may atomically persist `uv_initialized => true` for that
credential alongside accepted counter and backup changes. Trust applies
only to subsequent verified assertions. If authorization fails, leave the
record unchanged. An assertion without UV never clears initialized trust.
See [WebAuthn credential records](https://www.w3.org/TR/webauthn-3/#credential-record).

### Counter policy

Two zero counts give `counter_status => zero`. A higher received count
gives `increased`. Every other case, including a reset to zero, returns
`{error, counter_anomaly}` by default. With `counter_policy => report`,
the result is `{counter_anomaly, Map}` with `counter_status => anomaly`.
This takes precedence over first UV and does not authorize UV initialization.
The signed value is `received_sign_count` and the proposed high-water mark
is `sign_count`. Concurrent requests can arrive out of order.

Before issuing a session, atomically persist the accepted counter and backup
state against the same active credential and owner. If another request has
updated the credential, recheck against the latest state. Never reduce the
stored counter or replace the credential record with the assertion result.

## Client data and RP ID

Generate a fresh 32-byte challenge with `webauthn_client_data:challenge/0`.
Send its unpadded base64url encoding to the browser for conversion to bytes.
Keep the raw challenge on the server, bound to the session, ceremony and
account when known. The application must enforce expiry and atomically
consume the challenge once. The library stores no state.

```erlang
Expected = #{ceremony => authentication, challenge => StoredChallenge,
             origins => [<<"https://login.example.org">>],
             rp_id => <<"example.org">>},
Result = webauthn_client_data:verify(ClientDataJSON, AuthData, authentication, Expected).
```

Use `registration` for creation. Pass the original binary client JSON and
authenticator data after base64url decoding. For registration, extract the
`authData` byte string from the attestation object first. The result is
`{ok, ParsedAuthData}` or `{error, Reason}`. Both inputs are limited to
64 KiB. Unknown JSON fields are allowed and duplicate members are rejected.

Configure trusted lowercase ASCII DNS names (use IDNA A-labels) and exact
HTTPS origins without paths or default ports. HTTP is accepted only for
`localhost`. The RP ID must equal the host or be a parent domain you control.
Configure the optional [public suffix check](SECURITY.md#rp-configuration)
when issuing options. No suffix list is bundled. Cross-origin frames,
related origins outside the RP domain and legacy AppID are unsupported.

These checks cover the operation, challenge, origin and RP ID hash from
[WebAuthn section 7](https://www.w3.org/TR/webauthn-3/#sctn-rp-operations).
For authentication, also verify the signature over the same original inputs.

## Cryptographic errors

Challenge generation, hashing, key validation and signature verification can return
`{error, crypto_unavailable}`, `{error, invalid_crypto_input}` or
`{error, crypto_failure}`. A signature mismatch returns
`{error, invalid_signature}`. Fail closed, report provider failures
internally and avoid exposing diagnostic details to clients. Never
substitute a predictable challenge if randomness is unavailable.

## COSE keys and signatures

At registration, pass the credential public key and the server's original
list of offered COSE algorithm IDs to `webauthn_cose:parse/2`. It accepts
either the decoded key map or its exact CBOR bytes. Store the validated
CBOR with the credential ID and account. Use `parse/1` to reload that key.

```erlang
{ok, Key} = webauthn_cose:parse(StoredKeyCBOR),
Result = webauthn_cose:verify_assertion(Key, AuthData, ClientDataJSON, Signature).
```

All assertion inputs are binary bytes after base64url decoding. The verifier
appends SHA-256 of the original client JSON to the original authenticator
data. For already assembled signed bytes, use `verify(Key, Data, Signature)`.
Both return `ok` or `{error, Reason}`. Only pass keys returned by the parser.

* ES256 (-7) requires an uncompressed P-256 key with two 32-byte coordinates
  on the curve and a DER-encoded ECDSA signature.
* Ed25519 accepts EdDSA (-8) with curve 6 and the fully specified
  [Ed25519 identifier (-19)](https://www.rfc-editor.org/rfc/rfc9864.html).
  Offer and store each ID exactly. A response using one cannot satisfy an
  offer of only the other. The parser requires a 32-byte OKP public key,
  checks the encoded point and rejects small-order keys. OTP verifies a
  raw 64-byte [Ed25519 signature](https://www.rfc-editor.org/rfc/rfc8032.html)
  over the assembled bytes without an extra SHA-256 step.
* RS256 (-257) uses RSA PKCS#1 v1.5 with SHA-256. Local limits require an
  odd 2048–8192 bit modulus and an odd exponent from 3 through 2^32 − 1.

A valid signature alone does not establish a successful login. The caller
must bind the credential to the account, validate client data as above,
and enforce presence, verification and counter policy. The tests use the published
[WebAuthn examples](https://www.w3.org/TR/webauthn-3/#sctn-test-vectors)
from sections 16.2 and 16.10.

## Authenticator data

Use `webauthn_auth_data:parse(Binary, registration)` or
`webauthn_auth_data:parse(Binary, authentication)` to check that attested
credential data is present or absent as required. Use `parse/1` to inspect
either form. Both return `{ok, Map}` or `{error, Reason}`.

The map contains the RP ID hash, presence and verification flags, backup
eligibility and state, signature counter, attested credential data and
extensions. Absent sections are `undefined`. Attested data includes the
AAGUID, credential ID and both decoded and original CBOR forms of the key.

The parser accepts up to 64 KiB, requires credential IDs of 1–1023 bytes,
rejects nonzero reserved bits and requires text keys for extensions.
It checks the structure of the data only. Retain the original binary for
signature verification and check the RP ID hash and flags before trusting it.
See [WebAuthn authenticator data](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data).

## CBOR

Use `webauthn_cbor:decode(Binary)` for a complete item. It returns
`{ok, Value}` or `{error, Reason}`. For a credential public key followed by
extension data, `webauthn_cbor:decode_next(Binary)` returns
`{ok, Value, Rest}` on success. The caller must validate the remainder.

The decoder accepts a subset of [CTAP2 canonical CBOR](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#message-encoding).
Integers, booleans and null map to Erlang integers and atoms. Text becomes
a UTF-8 binary and byte strings become `{bytes, Binary}`. Arrays and maps
become lists and maps. Map keys must be scalar, unique and in canonical order.
Indefinite lengths, non-minimal arguments, tags, floats and other simple
values are rejected.

Both entry points limit the entire input to 64 KiB, nesting to 16 containers,
and each array or map to 1,024 elements or pairs. These are local limits.

## License

[Apache License 2.0](LICENSE)
