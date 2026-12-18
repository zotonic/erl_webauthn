-module(webauthn_client_data_tests).

-include_lib("eunit/include/eunit.hrl").

-define(ORIGIN, <<"https://login.example.org">>).
-define(RP, <<"example.org">>).

expected() ->
    #{ceremony => authentication, challenge => <<-1:256>>, rp_id => ?RP, origins => [?ORIGIN]}.

client() ->
    #{<<"type">> => <<"webauthn.get">>, <<"origin">> => ?ORIGIN,
      <<"challenge">> => <<"__________________________________________8">>}.

json(Map) -> iolist_to_binary(json:encode(Map)).

auth(RP) ->
    Hash = crypto:hash(sha256, RP),
    <<Hash/binary, 5, 42:32>>.

verify(JSON, Expected) ->
    webauthn_client_data:verify(JSON, auth(?RP), authentication, Expected).

challenge_test() ->
    Raw = webauthn_client_data:challenge(),
    ?assertEqual(32, byte_size(Raw)),
    ?assertNotEqual(Raw, webauthn_client_data:challenge()),
    Encoded = base64:encode(Raw, #{mode => urlsafe, padding => false}),
    ?assertMatch({ok, #{sign_count := 42}},
        verify(json((client())#{<<"challenge">> => Encoded}), (expected())#{challenge => Raw})).

%% WebAuthn section 16.2. The client includes an unknown extraData field.
registration_test() ->
    {#{client_data_json := Client, attestation_object := Object}, Expected} =
        webauthn_fixtures:registration(),
    {ok, #{<<"authData">> := {bytes, Auth}}} = webauthn_cbor:decode(Object),
    ?assertMatch({ok, #{attested_credential_data := #{}}},
                 webauthn_client_data:verify(Client, Auth, registration, Expected)),
    ?assertEqual({error, invalid_expectations}, webauthn_client_data:verify(Client, Auth, authentication, Expected)),
    ?assertEqual({error, wrong_type}, webauthn_client_data:verify(Client, Auth, authentication,
                                                               Expected#{ceremony => authentication})),
    ?assertEqual({error, {auth_data, missing_attested_data}},
                 webauthn_client_data:verify(Client, auth(?RP), registration, Expected)).

json_test() ->
    Extra = (client())#{<<"future">> => [#{<<"key">> => true}], <<"crossOrigin">> => false},
    JSON = json(Extra),
    ?assertMatch({ok, _}, verify(<<239,187,191, JSON/binary, " \n">>, expected())),
    ?assertEqual({error, duplicate_key}, verify(<<"{\"origin\":1,\"\\u006frigin\":2}">>, expected())),
    ?assertEqual({error, duplicate_key}, verify(<<"{\"x\":{\"a\":1,\"a\":2}}">>, expected())),
    lists:foreach(fun(Bad) ->
        ?assertEqual({error, invalid_json}, verify(Bad, expected()))
    end, [<<>>, <<255>>, <<"[1]">>, <<"true">>, <<"{">>, <<JSON/binary,"{}">>, <<JSON/binary,0>>]),
    ?assertEqual({error, invalid_input}, verify(<<0:65537/unit:8>>, expected())).

client_fields_test_() ->
    [?_assertEqual({error, Reason}, verify(json((client())#{Field => Value}), expected()))
     || {Field, Reason, Values} <- [
        {<<"type">>, wrong_type, [<<"webauthn.create">>, <<"get">>, null]},
        {<<"challenge">>, challenge_mismatch, [<<>>, false, 42,
            <<"__________________________________________8=">>,
            <<"__________________________________________9">>,
            <<"//////////////////////////////////////////8">>]},
        {<<"origin">>, origin_mismatch, [null, [?ORIGIN], <<"https://example.org">>,
            <<"https://login.example.org.evil.test">>, <<"https://login.example.org/">>,
            <<"https://login.example.org:8443">>, <<"http://login.example.org">>]},
        {<<"crossOrigin">>, cross_origin, [true, null, 0, <<"false">>]},
        {<<"topOrigin">>, cross_origin, [?ORIGIN, null]}
    ], Value <- Values].

missing_fields_test() ->
    lists:foreach(fun(Field) ->
        ?assertMatch({error, _}, verify(json(maps:remove(Field, client())), expected()))
    end, maps:keys(client())).

origin_test() ->
    lists:foreach(fun({RP, Origin}) ->
        Expected = (expected())#{rp_id => RP, origins => [Origin]},
        Client = json((client())#{<<"origin">> => Origin}),
        ?assertMatch({ok, _}, webauthn_client_data:verify(Client, auth(RP), authentication, Expected))
    end, [{<<"localhost">>, <<"http://localhost:8000">>},
          {<<"localhost">>, <<"http://localhost">>}, {?RP, <<"https://example.org:8443">>}]),
    ?assertMatch({ok, _}, verify(json(client()), (expected())#{origins => [<<"https://example.org">>, ?ORIGIN]})).

expectations_test_() ->
    [?_assertEqual({error, invalid_expectations}, verify(json(client()), Config))
     || Config <- [#{}, (expected())#{challenge => <<0:120>>}, (expected())#{origins => []},
                   (expected())#{origins => [?ORIGIN | invalid]},
                   (expected())#{rp_id => <<"127.0.0.1">>, origins => [<<"https://127.0.0.1">>]},
                   (expected())#{rp_id => <<"ample.org">>}, (expected())#{rp_id => <<"https://example.org">>}]
         ++ [(expected())#{origins => [O]} || O <- [
            <<"https://badexample.org">>, <<"https://*.example.org">>, <<"https://example.org/path">>,
            <<"http://example.org">>, <<"https://user@example.org">>, <<"https://example.org:443">>,
            <<"https://example.org:65536">>, <<"https://example.org:4x">>, <<"https://example.org\n">>]]].

binding_test() ->
    JSON = json(client()),
    ?assertEqual({error, challenge_mismatch}, verify(JSON, (expected())#{challenge => <<0:256>>})),
    ?assertEqual({error, rp_id_mismatch},
        webauthn_client_data:verify(JSON, auth(<<"login.example.org">>), authentication, expected())),
    ?assertEqual({error, {auth_data, truncated}},
        webauthn_client_data:verify(JSON, <<>>, authentication, expected())).

json_limits_test() ->
    Nested = fun(N) -> lists:foldl(fun(_, A) -> [A] end, [], lists:seq(1, N)) end,
    Members = fun(N) -> maps:from_list([{integer_to_binary(I), I} || I <- lists:seq(1, N)]) end,
    WithExtra = fun(X) -> verify(json((client())#{<<"future">> => X}), expected()) end,
    lists:foreach(fun(Value) -> ?assertMatch({ok, _}, WithExtra(Value)) end,
        [Nested(14), Members(1024), lists:duplicate(1024, true), 1.25, 1 bsl 420]),
    lists:foreach(fun(Value) -> ?assertEqual({error, json_limit}, WithExtra(Value)) end,
        [Nested(15), Members(1025), lists:duplicate(1025, false), 1 bsl 430]),
    ?assertEqual({error, invalid_expectations}, verify(json(client()), (expected())#{challenge => <<0:8200>>})).
