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

%% @doc Decode the CTAP2 canonical CBOR subset used by WebAuthn.
%% Text is UTF-8. Byte strings retain their type, even as map keys.
-module(webauthn_cbor).

-export([decode/1, decode_next/1]).
-export_type([value/0, reason/0]).

%% Local resource limits, independent of the authenticator's transport limits.
-define(MAX_INPUT, 65536).
-define(MAX_DEPTH, 16).
-define(MAX_ITEMS, 1024).

-type scalar() :: integer() | binary() | {bytes, binary()} | boolean() | null.
-type value() :: scalar() | [value()] | #{scalar() => value()}.
-type reason() :: invalid_input | input_too_large | depth_limit | collection_limit
                | truncated | trailing_data | invalid_utf8 | invalid_header
                | indefinite_length | non_minimal | unsupported_type
                | invalid_key | duplicate_key | unordered_keys.

%% @doc Decode exactly one item, for example an attestation object.
-spec decode(Input) -> {ok, value()} | {error, reason()}
    when Input :: term().
decode(Input) ->
    case decode_next(Input) of
        {ok, Value, <<>>} -> {ok, Value};
        {ok, _, _} -> {error, trailing_data};
        {error, _} = Error -> Error
    end.

%% @doc Decode one item and preserve any following data, for example
%% authenticator extensions following a credential public key.
-spec decode_next(Input) -> {ok, value(), binary()} | {error, reason()}
    when Input :: term().
decode_next(Input) when not is_binary(Input) ->
    {error, invalid_input};
decode_next(Input) when byte_size(Input) > ?MAX_INPUT ->
    {error, input_too_large};
decode_next(Input) ->
    try item(Input, 0) of
        {Value, Rest} -> {ok, Value, Rest}
    catch
        throw:{cbor, Reason} -> {error, Reason}
    end.

item(<<>>, _) -> fail(truncated);
item(<<16#f4, Rest/binary>>, _) -> {false, Rest};
item(<<16#f5, Rest/binary>>, _) -> {true, Rest};
item(<<16#f6, Rest/binary>>, _) -> {null, Rest};
item(<<Major:3, 31:5, _/binary>>, _) when Major >= 2, Major =< 5 ->
    fail(indefinite_length);
item(<<_:3, Info:5, _/binary>>, _) when Info >= 28 ->
    fail(invalid_header);
item(<<Major:3, _:5, _/binary>>, _) when Major >= 6 ->
    fail(unsupported_type);
item(<<Major:3, Info:5, Data/binary>>, Depth) ->
    {N, Rest} = argument(Info, Data),
    value(Major, N, Rest, Depth).

%% The same shortest-form rule applies to integer magnitudes and lengths.
argument(N, Rest) when N < 24 -> {N, Rest};
argument(24, <<N, Rest/binary>>) -> minimal(N, 24, Rest);
argument(25, <<N:16, Rest/binary>>) -> minimal(N, 256, Rest);
argument(26, <<N:32, Rest/binary>>) -> minimal(N, 65536, Rest);
argument(27, <<N:64, Rest/binary>>) -> minimal(N, 1 bsl 32, Rest);
argument(_, _) -> fail(truncated).

minimal(N, Min, Rest) when N >= Min -> {N, Rest};
minimal(_, _, _) -> fail(non_minimal).

value(0, N, Rest, _) -> {N, Rest};
value(1, N, Rest, _) -> {-1 - N, Rest};
value(Type, N, Data, _) when Type =:= 2; Type =:= 3 ->
    case Data of
        <<String:N/binary, Rest/binary>> when Type =:= 2 ->
            {{bytes, String}, Rest};
        <<String:N/binary, Rest/binary>> ->
            validate_utf8(String),
            {String, Rest};
        _ ->
            fail(truncated)
    end;
value(_, _, _, Depth) when Depth >= ?MAX_DEPTH -> fail(depth_limit);
value(_, N, _, _) when N > ?MAX_ITEMS -> fail(collection_limit);
value(4, N, Data, Depth) -> array(N, Data, Depth + 1, []);
value(5, N, Data, Depth) -> pairs(N, Data, Depth + 1, <<>>, #{}).

validate_utf8(<<>>) -> ok;
validate_utf8(<<_/utf8, Rest/binary>>) -> validate_utf8(Rest);
validate_utf8(_) -> fail(invalid_utf8).

array(0, Rest, _, Acc) ->
    {lists:reverse(Acc), Rest};
array(N, Data, Depth, Acc) ->
    {Value, Rest} = item(Data, Depth),
    array(N - 1, Rest, Depth, [Value | Acc]).

pairs(0, Rest, _, _, Acc) ->
    {Acc, Rest};
pairs(_, <<Type:3, _/bitstring>>, _, _, _) when Type =:= 4; Type =:= 5 ->
    fail(invalid_key);
pairs(N, Data, Depth, Previous, Acc) ->
    {Key, AfterKey} = item(Data, Depth),
    %% For scalar keys CTAP2 order is lexical order of the encoded bytes.
    %% Compare before inserting so duplicate keys cannot overwrite values.
    Encoded = binary:part(Data, 0, byte_size(Data) - byte_size(AfterKey)),
    case Encoded of
        Previous -> fail(duplicate_key);
        _ when Encoded < Previous -> fail(unordered_keys);
        _ -> ok
    end,
    {Value, Rest} = item(AfterKey, Depth),
    pairs(N - 1, Rest, Depth, Encoded, Acc#{Key => Value}).

-spec fail(reason()) -> no_return().
fail(Reason) ->
    throw({cbor, Reason}).
