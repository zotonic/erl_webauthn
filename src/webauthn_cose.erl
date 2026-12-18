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

%% @doc WebAuthn credential public keys and signature verification.
%% The stored credential determines both the algorithm and the public key.
-module(webauthn_cose).

-export([parse/1, parse/2, verify/3, verify_assertion/4]).
-export_type([key/0, reason/0]).

-define(ES256, -7).
-define(RS256, -257).
-define(EDDSA, -8).
-define(ED25519, -19).

-opaque key() :: {ed25519, -8 | -19, binary()} | {es256, binary()} | {rs256, binary(), binary()}.
-type reason() :: webauthn_crypto:reason() | {cbor, webauthn_cbor:reason()} | unsupported_algorithm
                | algorithm_not_offered | invalid_key | invalid_input | invalid_signature.

%% @doc Accept a complete canonical COSE_Key or the decoded map from
%% webauthn_auth_data. WebAuthn requires alg and forbids optional parameters.
-spec parse(Input) -> {ok, key()} | {error, reason()} when Input :: term().
parse(Input) when is_binary(Input) ->
    case webauthn_cbor:decode(Input) of
        {ok, Map} when is_map(Map) -> parse(Map);
        {ok, _} -> {error, invalid_key};
        {error, Reason} -> {error, {cbor, Reason}}
    end;
parse(#{1 := 2, 3 := ?ES256, -1 := 1,
        -2 := {bytes, <<X:256>>}, -3 := {bytes, <<Y:256>>}} = Map)
        when map_size(Map) =:= 5 ->
    case on_curve(X, Y) of
        true -> {ok, {es256, <<4, X:256, Y:256>>}};
        false -> {error, invalid_key}
    end;
parse(#{1 := 3, 3 := ?RS256, -1 := {bytes, N}, -2 := {bytes, E}} = Map)
        when map_size(Map) =:= 4, is_binary(N), is_binary(E) ->
    rsa_key(N, E);
parse(#{1 := 1, 3 := Alg, -1 := 6, -2 := {bytes, <<_:256>> = Public}} = Map)
        when map_size(Map) =:= 4, (Alg =:= ?EDDSA orelse Alg =:= ?ED25519) ->
    ed25519_key(Alg, Public);
parse(#{3 := Alg}) when is_integer(Alg), Alg =/= ?ES256, Alg =/= ?RS256,
                        Alg =/= ?EDDSA, Alg =/= ?ED25519 ->
    {error, unsupported_algorithm};
parse(_) ->
    {error, invalid_key}.

%% @doc During registration, restrict the credential to the COSE algorithm
%% identifiers offered by the server in pubKeyCredParams.
-spec parse(Input, Offered) -> {ok, key()} | {error, reason()}
    when Input :: term(), Offered :: [integer()].
parse(Input, Offered) when is_list(Offered) ->
    maybe
        {ok, Key} ?= parse(Input),
        case lists:member(algorithm(Key), Offered) of
            true -> {ok, Key};
            false -> {error, algorithm_not_offered}
        end
    end.

algorithm({ed25519, Alg, _}) -> Alg;
algorithm({es256, _}) -> ?ES256;
algorithm({rs256, _, _}) -> ?RS256.

%% RFC 8032 section 5.1.3. The high bit encodes the sign of x.
%% Check that x² = (y² - 1)/(1 + d*y²) has a nonzero square root.
%% Multiplying by the denominator instead preserves quadratic residuosity.
ed25519_key(Alg, Public) ->
    P = (1 bsl 255) - 19,
    D = 37095705934669439343138083508754565189542113879843219016388785533085940283555,
    Y = binary:decode_unsigned(Public, little) band ((1 bsl 255) - 1),
    YY = Y * Y rem P,
    Den = (1 + D * YY) rem P,
    %% Exclude orders 1/2 (x=0), 4 (y=0), and 8 (doubling gives y=0,
    %% i.e. x² + y² = 0). Both possible signs have the same order.
    case Y < P andalso YY > 1 andalso (YY - 1 + YY * Den) rem P =/= 0 of
        true ->
            case webauthn_crypto:mod_pow((YY - 1) * Den rem P, (P - 1) div 2, P) of
                <<1>> -> {ok, {ed25519, Alg, Public}};
                {error, _} = Error -> Error;
                _ -> {error, invalid_key}
            end;
        false -> {error, invalid_key}
    end.

%% P-256 has cofactor one. Check field bounds and the curve equation
%% before accepting the uncompressed affine point for storage.
on_curve(X, Y) ->
    %% NIST SP 800-186 section 3.2.1.3, P-256 (a = -3).
    P = (1 bsl 256) - (1 bsl 224) + (1 bsl 192) + (1 bsl 96) - 1,
    B = 16#5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    X < P andalso Y < P andalso
        (Y * Y - X * X * X + 3 * X - B) rem P =:= 0.

%% Minimal unsigned big-endian integers. Limit the modulus to 2048..8192
%% bits and the odd exponent to 32 bits to bound verification cost.
rsa_key(<<First, _/binary>> = N, <<Head, _/binary>> = E)
        when First > 0, Head > 0, byte_size(E) =< 4, byte_size(N) =< 1024,
             (byte_size(N) > 256 orelse (byte_size(N) =:= 256 andalso First >= 128)) ->
    case binary:last(N) band 1 =:= 1 andalso binary:last(E) band 1 =:= 1
            andalso E =/= <<1>> of
        true -> {ok, {rs256, E, N}};
        false -> {error, invalid_key}
    end;
rsa_key(_, _) ->
    {error, invalid_key}.

%% @doc Verify the original signed bytes using a key returned by parse/1.
%% OTP expects DER ECDSA signatures and unsigned big-endian RSA signatures.
-spec verify(Key, Data, Signature) -> ok | {error, reason()}
    when Key :: key(), Data :: binary(), Signature :: binary().
verify(_, Data, Signature) when not is_binary(Data); not is_binary(Signature) ->
    {error, invalid_input};
verify({ed25519, _, Public}, Data, <<_:512>> = Signature) ->
    webauthn_crypto:verify(eddsa, Data, Signature, [Public, ed25519], []);
verify({es256, Point}, Data, Signature) when byte_size(Signature) >= 8,
                                            byte_size(Signature) =< 72 ->
    webauthn_crypto:verify(ecdsa, Data, Signature, [Point, secp256r1], []);
verify({rs256, E, N}, Data, Signature) when byte_size(Signature) =:= byte_size(N) ->
    webauthn_crypto:verify(rsa, Data, Signature, [E, N], [{rsa_padding, rsa_pkcs1_padding}]);
verify(_, _, _) ->
    {error, invalid_signature}.

%% @doc Verify only the assertion signature. Pass the original decoded
%% clientDataJSON bytes, without parsing or re-encoding them first.
-spec verify_assertion(Key, AuthData, ClientDataJSON, Signature) -> ok | {error, reason()}
    when Key :: key(), AuthData :: binary(), ClientDataJSON :: binary(), Signature :: binary().
verify_assertion(Key, AuthData, ClientDataJSON, Signature)
        when is_binary(AuthData), is_binary(ClientDataJSON) ->
    maybe
        <<_:256>> = Hash ?= webauthn_crypto:sha256(ClientDataJSON),
        verify(Key, <<AuthData/binary, Hash/binary>>, Signature)
    end;
verify_assertion(_, _, _, _) ->
    {error, invalid_input}.
