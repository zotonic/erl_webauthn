-module(webauthn_authentication_tests).

-include_lib("eunit/include/eunit.hrl").

-define(OWNER, <<"opaque-user-id">>).
-define(ID, <<"credential-id">>).

%% Verify the published signatures through the complete public API.
w3c_test_() ->
    [?_test(begin
        {Key, Auth, Client, Sig} = webauthn_fixtures:vector(Name),
        Expected = #{ceremony => authentication, origins => [<<"https://example.org">>], rp_id => <<"example.org">>,
                     challenge => binary:decode_hex(webauthn_fixtures:challenge(Name)),
                     user_verification => preferred},
        Response = #{type => <<"public-key">>, raw_id => ?ID, user_handle => ?OWNER,
                     authenticator_data => Auth, client_data_json => Client, signature => Sig},
        Stored = #{type => <<"public-key">>, rp_id => <<"example.org">>, uv_initialized => true,
                   credential_id => ?ID, user_handle => ?OWNER, algorithm => Alg,
                   credential_public_key_cbor => Key, sign_count => 0, backup_eligible => true},
        ?assertMatch({ok, #{counter_status := zero, user_verified := false, backup_state := true}},
                     webauthn:verify_authentication(Response, Stored, Expected))
    end) || {Name, Alg} <- [{es256, -7}, {rs256, -257}]].

registration_roundtrip_test() ->
    {Registration, Options} = webauthn_fixtures:registration(),
    {ok, Credential} = webauthn:verify_registration(Registration, Options#{user_verification => preferred}),
    {_, Auth, JSON, Sig} = webauthn_fixtures:vector(es256),
    Expected = #{ceremony => authentication, rp_id => <<"example.org">>, origins => [<<"https://example.org">>],
                 challenge => binary:decode_hex(webauthn_fixtures:challenge(es256)),
                        user_verification => preferred},
    Response = #{type => <<"public-key">>, raw_id => maps:get(credential_id, Credential),
                 user_handle => ?OWNER, authenticator_data => Auth, client_data_json => JSON,
                 signature => Sig},
    ?assertMatch({ok, #{user_handle := ?OWNER}},
        webauthn:verify_authentication(Response, Credential, Expected)).

%% Generate a real key for each assertion so all counter and flag cases are signed.
signed(Flags, Previous, Count) -> signed(Flags, Previous, Count, <<>>).

signed(Flags, Previous, Count, Extensions) ->
    {<<4, X:32/binary, Y:32/binary>>, Private} = crypto:generate_key(ecdh, secp256r1),
    Key = <<16#a5, 1, 2, 3, 16#26, 16#20, 1, 16#21, 16#58, 32, X/binary,
            16#22, 16#58, 32, Y/binary>>,
    {_, _, Client, _} = webauthn_fixtures:vector(es256),
    Hash = crypto:hash(sha256, <<"example.org">>),
    Auth = <<Hash/binary, Flags, Count:32, Extensions/binary>>,
    ClientHash = crypto:hash(sha256, Client),
    Sig = crypto:sign(ecdsa, sha256, <<Auth/binary, ClientHash/binary>>, [Private, secp256r1]),
    Response = #{type => <<"public-key">>, raw_id => ?ID, user_handle => ?OWNER,
                 authenticator_data => Auth, client_data_json => Client, signature => Sig},
    Stored = #{type => <<"public-key">>, rp_id => <<"example.org">>, uv_initialized => true,
               credential_id => ?ID, user_handle => ?OWNER, algorithm => -7,
               credential_public_key_cbor => Key, sign_count => Previous, backup_eligible => false},
    Expected = #{ceremony => authentication, origins => [<<"https://example.org">>], rp_id => <<"example.org">>,
                 challenge => binary:decode_hex(webauthn_fixtures:challenge(es256))},
    {Response, Stored, Expected}.

counter_test_() ->
    [?_test(begin
        {R, S, E} = signed(5, Old, New),
        ?assertMatch({ok, #{counter_status := Status, received_sign_count := New,
                           sign_count := New, user_verified := true}},
                     webauthn:verify_authentication(R, S, E))
    end) || {Old, New, Status} <- [{0,0,zero}, {0,1,increased}, {1,20,increased},
                                   {16#fffffffe,16#ffffffff,increased}]].

anomaly_test_() ->
    [?_test(begin
        {R, S, E} = signed(5, Old, New),
        ?assertEqual({error, counter_anomaly}, webauthn:verify_authentication(R, S, E)),
        ?assertMatch({counter_anomaly, #{counter_status := anomaly, received_sign_count := New, sign_count := Old}},
                     webauthn:verify_authentication(R, S, E#{counter_policy => report}))
    end) || {Old, New} <- [{1,1}, {12,3}, {1,0}, {16#ffffffff,0}]].

account_test() ->
    {R, S, E} = signed(5, 3, 4),
    Known = E#{user_handle => ?OWNER, allow_credentials => [<<"other">>, ?ID]},
    lists:foreach(fun(Response) ->
        ?assertEqual({error, user_handle_required}, webauthn:verify_authentication(Response, S, E)),
        ?assertMatch({ok, _}, webauthn:verify_authentication(Response, S, Known))
    end, [maps:remove(user_handle, R), R#{user_handle => null}]),
    ?assertMatch({ok, _}, webauthn:verify_authentication(R, S, Known)),
    ?assertEqual({error, user_handle_mismatch},
                 webauthn:verify_authentication(R#{user_handle => <<"other">>}, S, Known)).

binding_test_() ->
    {R, S, E} = signed(5, 1, 2),
    #{authenticator_data := Auth, client_data_json := Client} = R,
    <<Hash:32/binary, _/binary>> = Auth,
    [?_assertEqual({error, Reason}, webauthn:verify_authentication(Response, Stored, Expected))
     || {Response, Stored, Expected, Reason} <- [
        {R#{type => <<"bad">>}, S, E, invalid_input},
        {maps:remove(signature, R), S, E, invalid_input},
        {R#{raw_id => <<"other">>}, S, E, credential_id_mismatch},
        {R#{user_handle => <<>>}, S, E, user_handle_mismatch},
        {R, S, E#{user_handle => <<"wrong">>}, user_handle_mismatch},
        {R, S, E#{allow_credentials => [<<"other">>]}, credential_not_allowed},
        {R, S, E#{allow_credentials => [?ID | invalid]}, invalid_expectations},
        {R, S, E#{counter_policy => ignore}, invalid_expectations},
        {R, S, E#{user_verification => false}, invalid_expectations},
        {R, S, E#{challenge => <<0:256>>}, challenge_mismatch},
        {R, S, E#{origins => [<<"https://other.example.org">>]}, origin_mismatch},
        {R, S#{backup_eligible => true}, E, backup_eligibility_mismatch},
        {R, S#{algorithm => -257}, E, {credential_public_key, algorithm_not_offered}},
        {R, S#{credential_public_key_cbor => <<16#a0>>}, E, {credential_public_key, invalid_key}},
        {R, maps:remove(uv_initialized, S), E, invalid_credential},
        {R, S#{uv_initialized => 1}, E, invalid_credential},
        {R, S#{type => <<"other">>}, E, invalid_credential},
        {R, S#{rp_id => <<"other.org">>}, E, invalid_credential},
        {R, S, maps:remove(ceremony, E), invalid_expectations},
        {R, S, E#{ceremony => registration}, invalid_expectations},
        {R, S#{sign_count => -1}, E, invalid_credential},
        {R, S#{sign_count => 1 bsl 32}, E, invalid_credential},
        {R, maps:remove(user_handle, S), E, invalid_credential},
        {R#{client_data_json => <<Client/binary, " ">>}, S, E, invalid_signature},
        {R#{authenticator_data => <<Hash/binary,5,0:32>>}, S, E, invalid_signature},
        {R#{authenticator_data => <<0:256,5,2:32>>}, S, E, rp_id_mismatch},
        {R#{authenticator_data => <<Hash/binary,16#45,2:32>>}, S, E, {auth_data, unexpected_attested_data}},
        {R#{signature => <<>>}, S, E#{counter_policy => report}, invalid_signature}
    ]].

flags_test() ->
    {R, S, E} = signed(4, 0, 0),
    ?assertEqual({error, user_presence_required}, webauthn:verify_authentication(R, S, E)),
    {R1, S1, E1} = signed(1, 0, 0),
    ?assertEqual({error, user_verification_required}, webauthn:verify_authentication(R1, S1, E1)),
    {R2, S2, E2} = signed(16#1d, 0, 0),
    ?assertMatch({ok, #{backup_state := true}},
        webauthn:verify_authentication(R2, S2#{backup_eligible => true, backup_state => false}, E2)).

uv_trust_test() ->
    {R, Stored, E} = signed(5, 0, 1),
    Uninitialized = Stored#{uv_initialized => false},
    %% A successful signature and a new UV flag must not bootstrap trust.
    lists:foreach(fun(Policy) ->
        ?assertMatch({uv_initialization_required, #{user_verified := true,
                          uv_initialized := false, uv_trusted := false}},
            webauthn:verify_authentication(R, Uninitialized, E#{user_verification => Policy}))
    end, [required, preferred, discouraged]),
    ?assertMatch({ok, #{uv_initialized := true, user_verified := true, uv_trusted := true}},
                 webauthn:verify_authentication(R, Stored, E)),
    ?assertEqual({error, invalid_signature},
                 webauthn:verify_authentication(R#{signature => <<>>}, Uninitialized, E)),
    ?assertMatch({counter_anomaly, #{uv_initialized := false, uv_trusted := false}},
                 webauthn:verify_authentication(R, Uninitialized#{sign_count => 1}, E#{counter_policy => report})).

no_uv_test() ->
    {R, S, E} = signed(1, 0, 0),
    lists:foreach(fun(Initialized) ->
        ?assertMatch({ok, #{user_verified := false, uv_initialized := Initialized, uv_trusted := false}},
            webauthn:verify_authentication(R, S#{uv_initialized => Initialized}, E#{user_verification => preferred}))
    end, [true, false]).

extension_policy_test() ->
    {R, S, E} = signed(16#85, 0, 1, <<16#a1, 16#61, "x", 1>>),
    Response = R#{client_extensions => #{<<"x">> => 2}},
    ?assertEqual({error, unexpected_extensions},
        webauthn:verify_authentication(R, S, E#{extension_policy => reject})),
    ?assertMatch({ok, #{authenticator_extensions := undefined}},
        webauthn:verify_authentication(Response, S, E)),
    Return = E#{extension_policy => return_authenticator},
    {ok, Result} = webauthn:verify_authentication(Response, S, Return),
    ?assertEqual(#{<<"x">> => 1}, maps:get(authenticator_extensions, Result)),
    ?assertNot(maps:is_key(client_extensions, Result)),
    ?assertNot(maps:is_key(extensions, Result)),
    <<Prefix:40/binary, 1>> = maps:get(authenticator_data, R),
    ?assertEqual({error, invalid_signature},
        webauthn:verify_authentication(R#{authenticator_data => <<Prefix/binary, 2>>}, S, Return)).

client_extensions_test() ->
    {R, S, E} = signed(5, 0, 1),
    Strict = E#{extension_policy => reject},
    ?assertMatch({ok, _}, webauthn:verify_authentication(R#{client_extensions => #{}}, S, Strict)),
    ?assertEqual({error, unexpected_extensions},
        webauthn:verify_authentication(R#{client_extensions => #{<<"x">> => 1}}, S, Strict)),
    ?assertEqual({error, invalid_expectations},
        webauthn:verify_authentication(R, S, E#{extension_policy => unsupported})),
    lists:foreach(fun(Bad) ->
        ?assertEqual({error, invalid_client_extensions},
            webauthn:verify_authentication(R#{client_extensions => Bad}, S, E))
    end, [[], maps:from_keys(lists:seq(1,65), true)]),
    ?assertEqual({error, invalid_input}, webauthn:verify_authentication(R#{signature => <<0:8200>>}, S, E)),
    ?assertEqual({error, invalid_expectations},
        webauthn:verify_authentication(R, S, E#{allow_credentials => lists:duplicate(65, ?ID)})).
