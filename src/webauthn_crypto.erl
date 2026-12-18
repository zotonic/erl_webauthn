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

%% @doc Narrow exception boundary for OTP crypto. Never return backend
%% diagnostics to the client or translate unrelated Erlang exceptions.
-module(webauthn_crypto).

-export([challenge/0, sha256/1, mod_pow/3, verify/5]).
-export_type([reason/0]).

-type reason() :: crypto_unavailable | crypto_failure | invalid_crypto_input.

-spec challenge() -> binary() | {error, reason()}.
challenge() ->
    call(fun() -> crypto:strong_rand_bytes(32) end).

-spec sha256(binary()) -> binary() | {error, reason()}.
sha256(Data) ->
    call(fun() -> crypto:hash(sha256, Data) end).

-spec mod_pow(non_neg_integer(), pos_integer(), pos_integer()) -> binary() | {error, reason()}.
mod_pow(Base, Exponent, Modulus) ->
    call(fun() -> crypto:mod_pow(Base, Exponent, Modulus) end).

-spec verify(ecdsa | rsa | eddsa, binary(), binary(), list(), list()) ->
    ok | {error, invalid_signature | reason()}.
verify(Algorithm, Data, Signature, Key, Options) ->
    Digest = case Algorithm of eddsa -> none; _ -> sha256 end,
    case call(fun() -> crypto:verify(Algorithm, Digest, Data, Signature, Key, Options) end) of
        true -> ok;
        false -> {error, invalid_signature};
        {error, _} = Error -> Error
    end.

%% OTP versions and providers use both atom and tagged NIF errors.
call(Operation) ->
    try Operation()
    catch
        error:low_entropy -> {error, crypto_unavailable};
        error:notsup -> {error, crypto_unavailable};
        error:{notsup, _, _} -> {error, crypto_unavailable};
        error:badarg -> {error, invalid_crypto_input};
        error:{badarg, _, _} -> {error, invalid_crypto_input};
        error:{error, _, _} -> {error, crypto_failure}
    end.

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

%% Exercise failures without disabling algorithms in the system provider.
provider_error_test_() ->
    [?_assertEqual({error, Reason}, call(fun() -> error(Exception) end))
     || {Exception, Reason} <- [
        {low_entropy, crypto_unavailable}, {notsup, crypto_unavailable},
        {{notsup, {}, "disabled"}, crypto_unavailable},
        {badarg, invalid_crypto_input}, {{badarg, {}, "invalid"}, invalid_crypto_input},
        {{error, {}, "internal"}, crypto_failure}
    ]].

unexpected_error_test() ->
    ?assertError(function_clause, call(fun() -> error(function_clause) end)).
-endif.
