%% Copyright 2026 Marc Worrell
%% SPDX-License-Identifier: Apache-2.0
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.

%% @doc Stateless WebAuthn option generation and verification. The application owns the
%% session, single-use challenge, account binding and credential store.
-module(webauthn).

-export([validate_rp/1, registration_options/2, authentication_options/2]).
-export_type([extension_policy/0]).
-export([verify_registration/2, verify_authentication/3]).
-export_type([assertion/0, stored_credential/0, authentication_options/0, authentication/0]).
-export_type([registration/0, expected/0, credential/0, reason/0]).

-type extension_policy() :: ignore | reject | return_authenticator.

-type registration() :: #{
    client_extensions => map(),
    type := binary(),
    raw_id := binary(),
    client_data_json := binary(),
    attestation_object := binary(),
    transports => [binary()]
}.
-type expected() :: #{
    extension_policy => extension_policy(),
    ceremony := registration,
    user_handle := binary(),
    challenge := binary(),
    origins := [binary(), ...],
    rp_id := binary(),
    algorithms := [integer(), ...],
    user_verification => required | preferred | discouraged
}.
-type credential() :: #{
    type := binary(),
    rp_id := binary(),
    user_handle := binary(),
    uv_initialized := boolean(),
    transports := [binary()],
    credential_id := binary(),
    credential_public_key_cbor := binary(),
    algorithm := -7 | -257 | -8 | -19,
    aaguid := binary(),
    sign_count := non_neg_integer(),
    user_verified := boolean(),
    backup_eligible := boolean(),
    backup_state := boolean(),
    authenticator_extensions := map() | undefined
}.
-type assertion() :: #{
    client_extensions => map(),
    type := binary(),
    raw_id := binary(),
    client_data_json := binary(),
    authenticator_data := binary(),
    signature := binary(),
    user_handle => binary() | null | undefined
}.
-type stored_credential() :: #{
    type := binary(),
    rp_id := binary(),
    uv_initialized := boolean(),
    credential_id := binary(),
    credential_public_key_cbor := binary(),
    algorithm := -7 | -257 | -8 | -19,
    user_handle := binary(),
    sign_count := 0..16#ffffffff,
    backup_eligible := boolean(),
    atom() => term()
}.
-type authentication_options() :: #{
    extension_policy => extension_policy(),
    ceremony := authentication,
    challenge := binary(),
    origins := [binary(), ...],
    rp_id := binary(),
    user_verification => required | preferred | discouraged,
    user_handle => binary(),
    allow_credentials => [binary()],
    counter_policy => reject | report
}.
-type authentication() :: #{
    uv_initialized := boolean(),
    uv_trusted := boolean(),
    credential_id := binary(),
    user_handle := binary(),
    user_verified := boolean(),
    backup_eligible := boolean(),
    backup_state := boolean(),
    authenticator_extensions := map() | undefined,
    counter_status := zero | increased | anomaly,
    received_sign_count := non_neg_integer(),
    sign_count := non_neg_integer()
}.
-type reason() :: invalid_credential | credential_not_allowed | user_handle_required
                | user_handle_mismatch | backup_eligibility_mismatch
                | invalid_signature | counter_anomaly | invalid_transports
                | unexpected_extensions | invalid_client_extensions
                | webauthn_client_data:reason()
                | {attestation_object, webauthn_cbor:reason()}
                | invalid_attestation_object | unsupported_attestation
                | invalid_attestation_statement | user_presence_required
                | user_verification_required | credential_id_mismatch
                | {credential_public_key, webauthn_cose:reason()}.

%% @doc Validate trusted site configuration before accepting ceremonies.
-spec validate_rp(RP) -> ok | {error, webauthn_rp:reason()} when RP :: webauthn_options:rp().
validate_rp(RP) ->
    webauthn_rp:validate(RP).

%% @doc Send only PublicKey to the browser. Store Expected with the
%% authorized account and session until verify_registration/2.
-spec registration_options(RP, Options) ->
    {ok, PublicKey, expected()} | {error, invalid_options | webauthn_crypto:reason()}
    when RP :: webauthn_options:rp(), Options :: webauthn_options:creation(), PublicKey :: map().
registration_options(RP, Options) ->
    webauthn_options:registration(RP, Options).

%% @doc Pass an empty options map for discoverable sign-in. Keep Expected
%% on the server for verify_authentication/3.
-spec authentication_options(RP, Options) ->
    {ok, PublicKey, authentication_options()} | {error, invalid_options | webauthn_crypto:reason()}
    when RP :: webauthn_options:rp(), Options :: webauthn_options:request(), PublicKey :: map().
authentication_options(RP, Options) ->
    webauthn_options:authentication(RP, Options).

%% @doc Verify an explicit registration with none attestation (WebAuthn
%% sections 7.1 and 8.7). Supply raw bytes and the original server options.
%% Store the credential only if its ID is unique for this relying party.
-spec verify_registration(Response, Expected) -> {ok, credential()} | {error, reason()}
    when Response :: registration(), Expected :: expected().
verify_registration(#{
        type := <<"public-key">>, raw_id := Id,
        client_data_json := JSON, attestation_object := Object
    } = Response, Expected)
        when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 1023,
             is_binary(JSON), byte_size(JSON) =< 65536, is_binary(Object) ->
    maybe
        {ok, Algorithms, UV} ?= policy(Expected),
        {ok, AuthData} ?= none_attestation(Object),
        {ok, Data} ?= webauthn_client_data:verify(JSON, AuthData, registration, Expected),
        ok ?= check_flags(Data, UV),
        {ok, Checked} ?= extensions(Response, Data, Expected),
        #{attested_credential_data := Credential} = Data,
        ok ?= check_id(Id, Credential),
        #{credential_public_key := Key} = Credential,
        ok ?= check_key(Key, Algorithms),
        Transports = maps:get(transports, Response, []),
        ok ?= webauthn_options:validate_transports(Transports),
        {ok, result(Checked, Credential, Key, Expected, Transports)}
    end;
verify_registration(_, _) ->
    {error, invalid_input}.

policy(#{ceremony := registration, user_handle := Handle,
         algorithms := [_ | _] = Algorithms} = Expected)
        when is_binary(Handle), byte_size(Handle) >= 1, byte_size(Handle) =< 64 ->
    maybe
        {ok, UV} ?= verification_policy(Expected),
        case webauthn_options:algorithms(Algorithms) of
            true -> {ok, Algorithms, UV};
            false -> {error, invalid_expectations}
        end
    end;
policy(_) ->
    {error, invalid_expectations}.

verification_policy(Expected) ->
    case maps:get(user_verification, Expected, required) of
        UV when UV =:= required; UV =:= preferred; UV =:= discouraged -> {ok, UV};
        _ -> {error, invalid_expectations}
    end.

%% No extension semantics are implemented. Client outputs are unsigned
%% and never reach the result. Authentication checks these only after
%% verifying the signature over the original authenticator data.
extensions(Response, #{extensions := Auth} = Data, Expected) ->
    Client = maps:get(client_extensions, Response, #{}),
    case maps:get(extension_policy, Expected, ignore) of
        _ when not is_map(Client); map_size(Client) > 64 ->
            {error, invalid_client_extensions};
        reject when map_size(Client) > 0; Auth =/= undefined ->
            {error, unexpected_extensions};
        return_authenticator ->
            {ok, Data#{authenticator_extensions => Auth}};
        Policy when Policy =:= ignore; Policy =:= reject ->
            {ok, Data#{authenticator_extensions => undefined}};
        _ ->
            {error, invalid_expectations}
    end.

%% None has no attestation signature or trust chain. Never downgrade a
%% different format to none, even if the statement happens to be empty.
none_attestation(Object) ->
    case webauthn_cbor:decode(Object) of
        {ok, #{<<"fmt">> := <<"none">>, <<"attStmt">> := Statement,
               <<"authData">> := {bytes, AuthData}}} ->
            case Statement =:= #{} of
                true -> {ok, AuthData};
                false -> {error, invalid_attestation_statement}
            end;
        {ok, #{<<"fmt">> := Format}} when is_binary(Format), Format =/= <<"none">> ->
            {error, unsupported_attestation};
        {ok, _} -> {error, invalid_attestation_object};
        {error, Reason} -> {error, {attestation_object, Reason}}
    end.

check_flags(#{user_present := false}, _) -> {error, user_presence_required};
check_flags(#{user_verified := false}, required) -> {error, user_verification_required};
check_flags(_, _) -> ok.

check_id(Id, #{credential_id := Id}) -> ok;
check_id(_, _) -> {error, credential_id_mismatch}.

check_key(Key, Algorithms) ->
    case webauthn_cose:parse(Key, Algorithms) of
        {ok, _} -> ok;
        {error, Reason} -> {error, {credential_public_key, Reason}}
    end.

result(Data, Credential, #{3 := Algorithm}, #{rp_id := RP, user_handle := Owner}, Transports) ->
    Metadata = maps:with([sign_count, user_verified, backup_eligible, backup_state, authenticator_extensions], Data),
    Public = maps:with([credential_id, credential_public_key_cbor, aaguid], Credential),
    maps:merge(Metadata, Public#{
        type => <<"public-key">>, algorithm => Algorithm, rp_id => RP,
        user_handle => Owner, transports => Transports,
        uv_initialized => maps:get(user_verified, Data)
    }).

%% @doc Verify an assertion (WebAuthn section 7.2). Load the credential and
%% its owner's handle from trusted storage scoped to the expected RP.
%% Include user_handle in Expected only for an account identified in advance.
%% Only {ok, Result} is ordinary success. A first UV assertion needs
%% independent authorization before the application can initialize trust.
-spec verify_authentication(Response, Stored, Expected) ->
    {ok | uv_initialization_required | counter_anomaly, authentication()} | {error, reason()}
    when Response :: assertion(), Stored :: stored_credential(), Expected :: authentication_options().
verify_authentication(#{
        type := <<"public-key">>, raw_id := Id, client_data_json := JSON,
        authenticator_data := Auth, signature := Signature
    } = Response, Stored, Expected)
        when is_binary(Id), byte_size(Id) > 0, byte_size(Id) =< 1023,
             is_binary(JSON), is_binary(Auth), is_binary(Signature),
             byte_size(Signature) =< 1024, is_map(Expected) ->
    maybe
        {ok, UV} ?= verification_policy(Expected),
        ok ?= check_stored(Stored, Expected),
        ok ?= check_id(Id, Stored),
        ok ?= allowed(Id, maps:get(allow_credentials, Expected, [])),
        ok ?= check_handle(Response, Stored, Expected),
        {ok, Data} ?= webauthn_client_data:verify(JSON, Auth, authentication, Expected),
        ok ?= check_flags(Data, UV),
        {ok, Key} ?= stored_key(Stored),
        ok ?= webauthn_cose:verify_assertion(Key, Auth, JSON, Signature),
        {ok, Checked} ?= extensions(Response, Data, Expected),
        authentication_result(Checked, Stored, maps:get(counter_policy, Expected, reject))
    end;
verify_authentication(_, _, _) ->
    {error, invalid_input}.

check_stored(#{type := <<"public-key">>, rp_id := RP, uv_initialized := Initialized,
               credential_id := Id, user_handle := Handle, sign_count := Count,
               backup_eligible := BE, credential_public_key_cbor := Key, algorithm := Alg},
             #{ceremony := authentication, rp_id := RP})
        when is_boolean(Initialized), is_binary(Id), is_binary(Handle), byte_size(Handle) >= 1, byte_size(Handle) =< 64,
             is_integer(Count), Count >= 0, Count =< 16#ffffffff, is_boolean(BE),
             is_binary(Key), is_integer(Alg) -> ok;
check_stored(_, #{ceremony := authentication}) -> {error, invalid_credential};
check_stored(_, _) -> {error, invalid_expectations}.

stored_key(#{credential_public_key_cbor := CBOR, algorithm := Alg}) ->
    case webauthn_cose:parse(CBOR, [Alg]) of
        {ok, _} = Result -> Result;
        {error, Reason} -> {error, {credential_public_key, Reason}}
    end.

allowed(_, []) -> ok;
allowed(Id, [_ | _] = Ids) -> allowed(Id, Ids, false, 64);
allowed(_, _) -> {error, invalid_expectations}.

allowed(_, [], true, _) -> ok;
allowed(_, [], false, _) -> {error, credential_not_allowed};
allowed(Id, [Candidate | Rest], Found, Left)
        when Left > 0, is_binary(Candidate), byte_size(Candidate) > 0, byte_size(Candidate) =< 1023 ->
    allowed(Id, Rest, Found orelse Candidate =:= Id, Left - 1);
allowed(_, _, _, _) -> {error, invalid_expectations}.

check_handle(Response, #{user_handle := Owner}, Expected) ->
    case {maps:find(user_handle, Expected), maps:get(user_handle, Response, undefined)} of
        {{ok, Owner}, Owner} -> ok;
        {{ok, Owner}, Missing} when Missing =:= null; Missing =:= undefined -> ok;
        {error, Owner} -> ok;
        {error, Missing} when Missing =:= null; Missing =:= undefined -> {error, user_handle_required};
        _ -> {error, user_handle_mismatch}
    end.

%% BE is fixed at creation. BS can change. Only return state derived from
%% the signed bytes after verification, and never lower the stored counter.
authentication_result(#{backup_eligible := BE} = Data, #{backup_eligible := BE} = Stored, Policy)
        when Policy =:= reject; Policy =:= report ->
    #{sign_count := Old, credential_id := Id, user_handle := Owner} = Stored,
    #{sign_count := New, user_verified := Verified} = Data,
    #{uv_initialized := Initialized} = Stored,
    case counter_status(Old, New) of
        anomaly when Policy =:= reject -> {error, counter_anomaly};
        Status ->
            Metadata = maps:with([user_verified, backup_eligible, backup_state, authenticator_extensions], Data),
            Result = Metadata#{
                uv_initialized => Initialized, uv_trusted => Initialized andalso Verified,
                credential_id => Id, user_handle => Owner, counter_status => Status,
                received_sign_count => New, sign_count => max(Old, New)
            },
            decision(Result)
    end;
authentication_result(_, _, Policy) when Policy =/= reject, Policy =/= report ->
    {error, invalid_expectations};
authentication_result(_, _, _) ->
    {error, backup_eligibility_mismatch}.

%% Never promote trust here. An anomaly takes priority even on first UV.
decision(#{counter_status := anomaly} = Result) -> {counter_anomaly, Result};
decision(#{user_verified := true, uv_initialized := false} = Result) ->
    {uv_initialization_required, Result};
decision(Result) -> {ok, Result}.

counter_status(0, 0) -> zero;
counter_status(Old, New) when New > Old -> increased;
counter_status(_, _) -> anomaly.
