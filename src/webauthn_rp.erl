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

%% @doc Shared RP and serialized web origin validation. A configured public
%% suffix callback is evaluated at configuration and issuance time only.
-module(webauthn_rp).

-export([validate/1, valid/2]).
-export_type([reason/0]).

-type reason() :: invalid_rp | invalid_rp_id | invalid_origins | public_suffix | suffix_check_failed.

-spec validate(term()) -> ok | {error, reason()}.
validate(#{rp_id := Id, origins := Origins} = RP) ->
    case maps:without([rp_id, rp_name, origins, is_public_suffix], RP) =:= #{}
            andalso valid_name(RP) of
        true ->
            maybe
                ok ?= validate_domains(Id, Origins),
                check_suffix(Id, RP)
            end;
        false -> {error, invalid_rp}
    end;
validate(_) -> {error, invalid_rp}.

valid_name(#{rp_name := Name}) ->
    is_binary(Name) andalso byte_size(Name) > 0 andalso byte_size(Name) =< 256
        andalso is_binary(unicode:characters_to_binary(Name));
valid_name(_) -> true.

-spec valid(term(), term()) -> boolean().
valid(Id, Origins) -> validate_domains(Id, Origins) =:= ok.

validate_domains(Id, Origins) ->
    case is_binary(Id) andalso domain(Id) andalso
            (Id =:= <<"localhost">> orelse binary:match(Id, <<".">>) =/= nomatch) of
        false -> {error, invalid_rp_id};
        true ->
            case Origins =/= [] andalso valid_origins(Origins, Id, 32) of
                true -> ok;
                false -> {error, invalid_origins}
            end
    end.

%% Only an explicit false from the trusted local provider permits issuance.
check_suffix(Id, #{is_public_suffix := Check}) when is_function(Check, 1) ->
    try Check(Id) of
        false -> ok;
        true -> {error, public_suffix};
        _ -> {error, suffix_check_failed}
    catch
        _:_ -> {error, suffix_check_failed}
    end;
check_suffix(_, #{is_public_suffix := _}) -> {error, invalid_rp};
check_suffix(_, _) -> ok.

valid_origins([], _, _) -> true;
valid_origins([Origin | Rest], RP, Left)
        when Left > 0, is_binary(Origin), byte_size(Origin) =< 267 ->
    valid_origin(Origin, RP) andalso valid_origins(Rest, RP, Left - 1);
valid_origins(_, _, _) -> false.

%% Domain suffixes constrain configuration. Received origins must still
%% match a configured serialized origin byte for byte.
valid_origin(<<"https://", Authority/binary>>, RP) ->
    [Host | Port] = binary:split(Authority, <<":">>),
    domain(Host) andalso valid_port(Port, 443) andalso
        (Host =:= RP orelse lists:suffix([$. | binary_to_list(RP)], binary_to_list(Host)));
valid_origin(<<"http://localhost">>, <<"localhost">>) -> true;
valid_origin(<<"http://localhost:", Port/binary>>, <<"localhost">>) ->
    valid_port([Port], 80);
valid_origin(_, _) -> false.

valid_port([], _) -> true;
valid_port([<<First, _/binary>> = Port], Default)
        when First >= $1, First =< $9, byte_size(Port) =< 5 ->
    try binary_to_integer(Port) of
        N -> N =< 65535 andalso N =/= Default
    catch error:badarg -> false
    end;
valid_port(_, _) -> false.

domain(Name) when byte_size(Name) =< 253 ->
    Labels = binary:split(Name, <<".">>, [global]),
    Last = lists:last(Labels),
    re:run(Last, <<"[a-z]">>, [{capture, none}]) =:= match andalso
    re:run(Last, <<"^0x[0-9a-f]*$">>, [{capture, none}]) =:= nomatch andalso
    lists:all(fun(Label) ->
        re:run(Label, <<"\\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\z">>, [{capture, none}]) =:= match
    end, Labels);
domain(_) -> false.
