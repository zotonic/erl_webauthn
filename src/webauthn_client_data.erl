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

%% @doc Bind a WebAuthn response to the server's request (WebAuthn section 7).
%% The caller owns challenge expiry and single use. Successful validation
%% does not verify a signature, user presence or credential ownership.
-module(webauthn_client_data).

-export([challenge/0, verify/4, valid_rp/2]).
-export_type([expected/0, reason/0]).

-type expected() :: #{
    ceremony := registration | authentication,
    challenge := binary(),
    origins := [binary(), ...],
    rp_id := binary(),
    atom() => term()
}.
-type reason() :: webauthn_crypto:reason() | invalid_input | invalid_expectations | invalid_json | duplicate_key
                | json_limit | wrong_type | challenge_mismatch | origin_mismatch | cross_origin
                | rp_id_mismatch | {auth_data, webauthn_auth_data:reason()}.

%% @doc Raw bytes for publicKey.challenge. Store these on the server.
-spec challenge() -> binary() | {error, webauthn_crypto:reason()}.
challenge() ->
    webauthn_crypto:challenge().

%% @doc Use the original binary inputs and server-side expectations only.
%% Parse the authenticator data in the same ceremony as the client data.
-spec verify(ClientDataJSON, AuthData, Ceremony, Expected) ->
    {ok, webauthn_auth_data:data()} | {error, reason()}
    when ClientDataJSON :: binary(), AuthData :: binary(),
         Ceremony :: registration | authentication, Expected :: expected().
verify(JSON, Auth, Ceremony, Expected)
        when is_binary(JSON), byte_size(JSON) =< 65536, is_binary(Auth),
             (Ceremony =:= registration orelse Ceremony =:= authentication) ->
    maybe
        {ok, Challenge, Origins, RP} ?= expectations(Ceremony, Expected),
        {ok, Client} ?= decode(JSON),
        ok ?= check_client(Client, operation(Ceremony), Challenge, Origins),
        check_authenticator(Auth, Ceremony, RP)
    end;
verify(_, _, _, _) ->
    {error, invalid_input}.

operation(registration) -> <<"webauthn.create">>;
operation(authentication) -> <<"webauthn.get">>.

expectations(Ceremony, #{ceremony := Ceremony, challenge := Raw, origins := Origins, rp_id := RP})
        when is_binary(Raw), byte_size(Raw) >= 16, byte_size(Raw) =< 1024 ->
    case valid_rp(RP, Origins) of
        true -> {ok, base64:encode(Raw, #{mode => urlsafe, padding => false}), Origins, RP};
        false -> {error, invalid_expectations}
    end;
expectations(_, _) ->
    {error, invalid_expectations}.

%% @doc Check the serialized RP and origin fields in saved server state.
-spec valid_rp(term(), term()) -> boolean().
valid_rp(RP, Origins) -> webauthn_rp:valid(RP, Origins).

%% Strip a leading UTF-8 BOM only for parsing. Signatures cover the original.
decode(<<16#ef,16#bb,16#bf, JSON/binary>>) -> decode_object(JSON);
decode(JSON) -> decode_object(JSON).

%% Limit containers during decoding, including unknown client fields.
%% Keep only the top-level object. Nested values cannot match any required
%% scalar, but still undergo syntax, size and duplicate-key validation.
decode_object(JSON) ->
    Options = #{
        object_start => fun(Parent) -> {depth(Parent), #{}} end,
        object_push => fun put_member/3,
        object_finish => fun finish/2,
        array_start => fun(Parent) -> {depth(Parent), 0} end,
        array_push => fun push_element/2,
        array_finish => fun finish/2,
        integer => fun number/1,
        float => fun number/1
    },
    try json:decode(JSON, {0, root}, Options) of
        {Map, _, <<>>} when is_map(Map) -> {ok, Map};
        _ -> {error, invalid_json}
    catch
        throw:duplicate_key -> {error, duplicate_key};
        throw:json_limit -> {error, json_limit};
        error:_ -> {error, invalid_json}
    end.

depth({D, _}) when D < 16 -> D + 1;
depth(_) -> throw(json_limit).

finish({1, Map}, Parent) when is_map(Map) -> {Map, Parent};
finish(_, Parent) -> {container, Parent}.

put_member(Key, _, {_, Map}) when is_map_key(Key, Map) -> throw(duplicate_key);
put_member(_, _, {_, Map}) when map_size(Map) >= 1024 -> throw(json_limit);
put_member(Key, Value, {D, Map}) -> {D, Map#{Key => Value}}.

push_element(_, {D, Count}) when Count < 1024 -> {D, Count + 1};
push_element(_, _) -> throw(json_limit).

%% Client fields used by WebAuthn are strings and booleans. OTP checks the
%% number grammar, so no conversion to an arbitrary-size integer is needed.
number(Token) when byte_size(Token) =< 128 -> number;
number(_) -> throw(json_limit).

check_client(#{<<"type">> := Type, <<"challenge">> := Challenge} = Client,
             Type, Challenge, Origins) ->
    Origin = maps:get(<<"origin">>, Client, undefined),
    CrossOrigin = maps:get(<<"crossOrigin">>, Client, false),
    case lists:member(Origin, Origins) of
        false -> {error, origin_mismatch};
        true when CrossOrigin =/= false; is_map_key(<<"topOrigin">>, Client) ->
            {error, cross_origin};
        true -> ok
    end;
check_client(#{<<"type">> := Type}, Type, _, _) -> {error, challenge_mismatch};
check_client(_, _, _, _) -> {error, wrong_type}.

check_authenticator(Auth, Ceremony, RP) ->
    maybe
        <<_:256>> = Hash ?= webauthn_crypto:sha256(RP),
        check_hash(Auth, Ceremony, Hash)
    end.

check_hash(Auth, Ceremony, Hash) ->
    case webauthn_auth_data:parse(Auth, Ceremony) of
        {ok, #{rp_id_hash := Hash}} = Result -> Result;
        {ok, _} -> {error, rp_id_mismatch};
        {error, Reason} -> {error, {auth_data, Reason}}
    end.
