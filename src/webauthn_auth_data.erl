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

%% @doc Parse WebAuthn authenticator data (WebAuthn Level 3, section 6.1).
%% The caller verifies the signature over the original bytes, checks the RP ID
%% hash and applies user presence, verification and counter policy separately.
-module(webauthn_auth_data).

-export([parse/1, parse/2]).
-export_type([data/0, credential/0, reason/0]).

-type credential() :: #{
    aaguid := <<_:128>>,
    credential_id := binary(),
    credential_public_key := map(),
    credential_public_key_cbor := binary()
}.
-type data() :: #{
    rp_id_hash := <<_:256>>,
    user_present := boolean(),
    user_verified := boolean(),
    backup_eligible := boolean(),
    backup_state := boolean(),
    sign_count := 0..16#ffffffff,
    attested_credential_data := credential() | undefined,
    extensions := #{binary() => webauthn_cbor:value()} | undefined
}.
-type reason() :: invalid_input | input_too_large | truncated | reserved_flags
                | invalid_backup_flags | invalid_credential_id_length
                | missing_attested_data | unexpected_attested_data
                | invalid_public_key | invalid_extensions | trailing_data
                | {public_key | extensions, webauthn_cbor:reason()}.

%% @doc Parse either form when the caller only needs to inspect the data.
-spec parse(Input) -> {ok, data()} | {error, reason()} when Input :: term().
parse(Input) ->
    parse_data(Input, either).

%% @doc Enforce the AT flag for the expected ceremony.
-spec parse(Input, Ceremony) -> {ok, data()} | {error, reason()}
    when Input :: term(), Ceremony :: registration | authentication.
parse(Input, registration) -> parse_data(Input, registration);
parse(Input, authentication) -> parse_data(Input, authentication).

parse_data(Input, _) when not is_binary(Input) -> {error, invalid_input};
parse_data(Input, _) when byte_size(Input) > 65536 -> {error, input_too_large};
parse_data(<<Hash:32/binary, ED:1, AT:1, R2:1, BS:1, BE:1, UV:1, R1:1, UP:1,
             Count:32, Tail/binary>>, Ceremony) ->
    if
        R1 + R2 > 0 -> {error, reserved_flags};
        BS > BE -> {error, invalid_backup_flags};
        AT =:= 0, Ceremony =:= registration -> {error, missing_attested_data};
        AT =:= 1, Ceremony =:= authentication -> {error, unexpected_attested_data};
        true ->
            maybe
                {ok, Credential, Rest} ?= credential(AT, Tail),
                {ok, Extensions} ?= extensions(ED, Rest),
                {ok, #{
                    rp_id_hash => Hash,
                    user_present => UP =:= 1,
                    user_verified => UV =:= 1,
                    backup_eligible => BE =:= 1,
                    backup_state => BS =:= 1,
                    sign_count => Count,
                    attested_credential_data => Credential,
                    extensions => Extensions
                }}
            end
    end;
parse_data(_, _) -> {error, truncated}.

credential(0, Tail) ->
    {ok, undefined, Tail};
credential(1, <<_:128, Length:16, _/binary>>) when Length =:= 0; Length > 1023 ->
    {error, invalid_credential_id_length};
credential(1, <<Aaguid:16/binary, Length:16, Id:Length/binary, Data/binary>>) ->
    %% The key has no length prefix. Keep its exact encoding apart from ED.
    case webauthn_cbor:decode_next(Data) of
        {ok, Key, Rest} when is_map(Key), map_size(Key) > 0 ->
            {ok, #{
                aaguid => Aaguid,
                credential_id => Id,
                credential_public_key => Key,
                credential_public_key_cbor => binary:part(Data, 0, byte_size(Data) - byte_size(Rest))
            }, Rest};
        {ok, _, _} -> {error, invalid_public_key};
        {error, Reason} -> {error, {public_key, Reason}}
    end;
credential(1, _) ->
    {error, truncated}.

extensions(0, <<>>) -> {ok, undefined};
extensions(0, _) -> {error, trailing_data};
extensions(1, Data) ->
    case webauthn_cbor:decode(Data) of
        {ok, Map} when is_map(Map) ->
            case lists:all(fun is_binary/1, maps:keys(Map)) of
                true -> {ok, Map};
                false -> {error, invalid_extensions}
            end;
        {ok, _} -> {error, invalid_extensions};
        {error, Reason} -> {error, {extensions, Reason}}
    end.
