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

%% @doc Construct WebAuthn JSON dictionaries and matching verification state.
%% Binary JSON keys and base64url strings are confined to the browser map.
-module(webauthn_options).

-export([registration/2, authentication/2, validate_transports/1, algorithms/1]).
-export_type([rp/0, creation/0, request/0]).

-type preference() :: required | preferred | discouraged.
-type rp() :: #{rp_id := binary(), origins := [binary(), ...], rp_name => binary(),
                is_public_suffix => fun((binary()) -> boolean())}.
-type descriptor() :: binary() | #{credential_id := binary(), transports => [binary()], atom() => term()}.
-type creation() :: #{
    user_handle := binary(), name := binary(), display_name := binary(),
    algorithms => [-7 | -257 | -8 | -19, ...], exclude_credentials => [descriptor()],
    resident_key => preference(), user_verification => preference(),
    extension_policy => webauthn:extension_policy(), timeout => pos_integer()
}.
-type request() :: #{
    user_handle => binary(), allow_credentials => [descriptor()],
    user_verification => preference(), counter_policy => reject | report,
    extension_policy => webauthn:extension_policy(), timeout => pos_integer()
}.

-spec registration(rp(), creation()) -> {ok, map(), webauthn:expected()} | {error, invalid_options | webauthn_crypto:reason()}.
registration(#{rp_name := RPName} = RP, #{
        user_handle := Handle, name := Name, display_name := Display
    } = Options) ->
    Algs = maps:get(algorithms, Options, [-7, -257]),
    Exclude = maps:get(exclude_credentials, Options, []),
    Resident = maps:get(resident_key, Options, required),
    Keys = [user_handle, name, display_name, algorithms, exclude_credentials,
            resident_key, user_verification, extension_policy, timeout],
    case maps:without(Keys, Options) =:= #{} andalso
            valid_text(Name) andalso valid_text(Display) andalso
            valid_handle(Handle) andalso preference(Resident) andalso
            algorithms(Algs) andalso valid_descriptors(Exclude) of
        true ->
            maybe
                {ok, Base, Expected} ?= common(RP, Options),
                #{rp_id := Id, user_verification := UV} = Expected,
                Public = Base#{
                    <<"rp">> => #{<<"id">> => Id, <<"name">> => RPName},
                    <<"user">> => #{<<"id">> => encode(Handle), <<"name">> => Name,
                                    <<"displayName">> => Display},
                    <<"pubKeyCredParams">> => [#{<<"type">> => <<"public-key">>, <<"alg">> => A}
                                               || A <- Algs],
                    <<"excludeCredentials">> => descriptors(Exclude),
                    <<"attestation">> => <<"none">>,
                    <<"authenticatorSelection">> => #{
                        <<"residentKey">> => atom_to_binary(Resident),
                        <<"requireResidentKey">> => Resident =:= required,
                        <<"userVerification">> => atom_to_binary(UV)
                    }
                },
                {ok, Public, Expected#{ceremony => registration, user_handle => Handle, algorithms => Algs}}
            end;
        false -> {error, invalid_options}
    end;
registration(_, _) -> {error, invalid_options}.

-spec authentication(rp(), request()) ->
    {ok, map(), webauthn:authentication_options()} | {error, invalid_options | webauthn_crypto:reason()}.
authentication(RP, Options) when is_map(Options) ->
    Allow = maps:get(allow_credentials, Options, []),
    Policy = maps:get(counter_policy, Options, reject),
    Keys = [user_handle, allow_credentials, counter_policy, user_verification, extension_policy, timeout],
    case maps:without(Keys, Options) =:= #{} andalso valid_descriptors(Allow) andalso
            (Policy =:= reject orelse Policy =:= report) andalso
            (not is_map_key(user_handle, Options) orelse valid_handle(maps:get(user_handle, Options))) of
        true ->
            maybe
                {ok, Base, Expected} ?= common(RP, Options),
                #{rp_id := Id, user_verification := UV} = Expected,
                Public = Base#{
                    <<"rpId">> => Id,
                    <<"userVerification">> => atom_to_binary(UV),
                    <<"allowCredentials">> => descriptors(Allow)
                },
                State = Expected#{ceremony => authentication, counter_policy => Policy,
                                  allow_credentials => [id(Item) || Item <- Allow]},
                {ok, Public, maps:merge(State, maps:with([user_handle], Options))}
            end;
        false -> {error, invalid_options}
    end;
authentication(_, _) -> {error, invalid_options}.

common(#{rp_id := Id, origins := Origins} = RP, Options) ->
    UV = maps:get(user_verification, Options, required),
    Timeout = maps:get(timeout, Options, 60000),
    Extensions = maps:get(extension_policy, Options, ignore),
    case webauthn_rp:validate(RP) =:= ok andalso preference(UV) andalso
            lists:member(Extensions, [ignore, reject, return_authenticator]) andalso
            is_integer(Timeout) andalso Timeout > 0 andalso Timeout =< 16#ffffffff of
        true ->
            maybe
                <<_:256>> = Challenge ?= webauthn_client_data:challenge(),
                {ok, #{<<"challenge">> => encode(Challenge), <<"timeout">> => Timeout},
                     #{challenge => Challenge, rp_id => Id, origins => Origins, user_verification => UV,
                       extension_policy => Extensions}}
            end;
        false -> {error, invalid_options}
    end;
common(_, _) -> {error, invalid_options}.

encode(Bytes) ->
    base64:encode(Bytes, #{mode => urlsafe, padding => false}).

%% Accept raw IDs or stored records. Only expose the descriptor fields.
descriptors(Items) ->
    [descriptor(Item) || Item <- Items].

descriptor(Item) ->
    Base = #{<<"type">> => <<"public-key">>, <<"id">> => encode(id(Item))},
    case Item of
        #{transports := [_ | _] = Hints} -> Base#{<<"transports">> => Hints};
        _ -> Base
    end.

id(#{credential_id := Id}) -> Id;
id(Id) -> Id.

valid_descriptors(Items) -> valid_descriptors(Items, 64).

valid_descriptors([], _) -> true;
valid_descriptors([Item | Rest], Left) when Left > 0 ->
    Id = id(Item),
    is_binary(Id) andalso byte_size(Id) > 0 andalso byte_size(Id) =< 1023 andalso
        valid_hints(Item) andalso valid_descriptors(Rest, Left - 1);
valid_descriptors(_, _) -> false.

valid_hints(#{transports := Hints}) -> validate_transports(Hints) =:= ok;
valid_hints(_) -> true.

%% Transports are untrusted hints. Preserve unknown names for future clients.
-spec validate_transports(term()) -> ok | {error, invalid_transports}.
validate_transports(Hints) -> validate_transports(Hints, 16).

validate_transports([], _) -> ok;
validate_transports([Hint | Rest], Left) when Left > 0, is_binary(Hint), byte_size(Hint) =< 64 ->
    case valid_text(Hint) of
        true -> validate_transports(Rest, Left - 1);
        false -> {error, invalid_transports}
    end;
validate_transports(_, _) -> {error, invalid_transports}.

valid_text(Text) when is_binary(Text), byte_size(Text) > 0, byte_size(Text) =< 256 ->
    is_binary(unicode:characters_to_binary(Text));
valid_text(_) -> false.

valid_handle(Handle) ->
    is_binary(Handle) andalso byte_size(Handle) >= 1 andalso byte_size(Handle) =< 64.

preference(Value) ->
    Value =:= required orelse Value =:= preferred orelse Value =:= discouraged.

-spec algorithms(term()) -> boolean().
algorithms([_ | _] = Algs) -> algorithms(Algs, [-7, -257, -8, -19]);
algorithms(_) -> false.

algorithms([], _) -> true;
algorithms([Alg | Rest], Available) ->
    lists:member(Alg, Available) andalso algorithms(Rest, lists:delete(Alg, Available));
algorithms(_, _) -> false.
