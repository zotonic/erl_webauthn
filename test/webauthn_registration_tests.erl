-module(webauthn_registration_tests).

-include_lib("eunit/include/eunit.hrl").

w3c_registration_test() ->
    {Response, Expected} = webauthn_fixtures:registration(),
    ?assertEqual({error, user_verification_required},
                 webauthn:verify_registration(Response, Expected)),
    {ok, Result} = webauthn:verify_registration(Response, Expected#{user_verification => preferred}),
    #{raw_id := Id} = Response,
    ?assertMatch(#{credential_id := Id, algorithm := -7, user_verified := false,
                   sign_count := 0, backup_eligible := true, backup_state := true,
                   authenticator_extensions := undefined}, Result),
    ?assertEqual(binary:decode_hex(<<"8446ccb9ab1db374750b2367ff6f3a1f">>), maps:get(aaguid, Result)),
    ?assertMatch({ok, _}, webauthn_cose:parse(maps:get(credential_public_key_cbor, Result), [-7])).

%% Reuse the published credential while varying flags, counter and extensions.
auth_data() ->
    {#{attestation_object := Object}, _} = webauthn_fixtures:registration(),
    {ok, #{<<"authData">> := {bytes, Auth}}} = webauthn_cbor:decode(Object),
    Auth.

object(Auth) when byte_size(Auth) < 256 ->
    <<16#a3, 16#63, "fmt", 16#64, "none", 16#67, "attStmt", 16#a0,
      16#68, "authData", 16#58, (byte_size(Auth)), Auth/binary>>;
object(Auth) ->
    <<16#a3, 16#63, "fmt", 16#64, "none", 16#67, "attStmt", 16#a0,
      16#68, "authData", 16#59, (byte_size(Auth)):16, Auth/binary>>.

verify(Auth) ->
    {Response, Expected} = webauthn_fixtures:registration(),
    webauthn:verify_registration(Response#{attestation_object => object(Auth)}, Expected).

extensions_test() ->
    <<Hash:32/binary, _:40, Rest/binary>> = auth_data(),
    Ext = <<16#a1, 16#6b, "credProtect", 3>>,
    Auth = <<Hash/binary, 16#c5, 123:32, Rest/binary, Ext/binary>>,
    {R, E} = webauthn_fixtures:registration(),
    Response = R#{attestation_object => object(Auth)},
    ?assertMatch({ok, #{authenticator_extensions := undefined}}, verify(Auth)),
    ?assertEqual({error, unexpected_extensions},
        webauthn:verify_registration(Response, E#{extension_policy => reject})),
    {ok, Result} = webauthn:verify_registration(Response, E#{extension_policy => return_authenticator}),
    ?assertMatch(#{sign_count := 123, user_verified := true, backup_eligible := false,
                   backup_state := false, authenticator_extensions := #{<<"credProtect">> := 3}}, Result),
    ?assertMatch({ok, _}, webauthn_cose:parse(maps:get(credential_public_key_cbor, Result))).

rsa_registration_test() ->
    {[E, N], Private} = crypto:generate_key(rsa, {2048, 65537}),
    Key = <<16#a4, 1, 3, 3, 16#39, 256:16, 16#20, 16#59, 256:16, N/binary,
            16#21, 16#43, E/binary>>,
    <<Hash:32/binary, _:40, Credential:50/binary, _/binary>> = auth_data(),
    {ok, Result} = verify(<<Hash/binary, 16#45, 1:32, Credential/binary, Key/binary>>),
    ?assertMatch(#{algorithm := -257, credential_public_key_cbor := Key}, Result),
    {ok, Stored} = webauthn_cose:parse(maps:get(credential_public_key_cbor, Result)),
    Sig = crypto:sign(rsa, sha256, <<"test">>, Private),
    ?assertEqual(ok, webauthn_cose:verify(Stored, <<"test">>, Sig)).

flags_test_() ->
    <<Hash:32/binary, _, Rest/binary>> = auth_data(),
    [?_assertEqual({error, Reason}, verify(<<Hash/binary, Flags, Rest/binary>>))
     || {Flags, Reason} <- [
        {16#44, user_presence_required},
        {16#41, user_verification_required},
        {16#55, {auth_data, invalid_backup_flags}},
        {16#05, {auth_data, missing_attested_data}},
        {16#c5, {auth_data, {extensions, truncated}}}
    ]].

invalid_attestation_test_() ->
    {#{attestation_object := Object} = Response, Expected} = webauthn_fixtures:registration(),
    Replace = fun(From, To) -> binary:replace(Object, From, To) end,
    [?_assertEqual({error, Reason},
                   webauthn:verify_registration(Response#{attestation_object => Bad}, Expected))
     || {Bad, Reason} <- [
        {<<>>, {attestation_object, truncated}},
        {<<Object/binary, 0>>, {attestation_object, trailing_data}},
        {<<16#a2, 1, 0, 1, 0>>, {attestation_object, duplicate_key}},
        {<<16#80>>, invalid_attestation_object},
        {<<16#a0>>, invalid_attestation_object},
        {Replace(<<"none">>, <<"NONE">>), unsupported_attestation},
        {Replace(<<16#64, "none">>, <<16#66, "packed">>), unsupported_attestation},
        {Replace(<<16#64, "none">>, <<16#44, "none">>), invalid_attestation_object},
        {Replace(<<16#a0>>, <<16#a1, 1, 2>>), invalid_attestation_statement},
        {Replace(<<16#a0>>, <<16#80>>), invalid_attestation_statement},
        {Replace(<<16#58, 16#a4>>, <<16#80>>), {attestation_object, trailing_data}},
        {<<16#a3,16#63,"fmt",16#64,"none",16#67,"attStmt",16#a0,16#68,"authData",16#60>>,
         invalid_attestation_object}
    ]].

binding_test_() ->
    {R, E0} = webauthn_fixtures:registration(),
    E = E0#{user_verification => preferred},
    [?_assertEqual({error, Reason}, webauthn:verify_registration(Response, Expected))
     || {Response, Expected, Reason} <- [
        {maps:remove(raw_id, R), E, invalid_input},
        {R#{raw_id => <<"other">>}, E, credential_id_mismatch},
        {R#{type => <<"other">>}, E, invalid_input},
        {R#{client_data_json => <<"{}">>}, E, wrong_type},
        {R, E#{challenge => <<0:256>>}, challenge_mismatch},
        {R, E#{origins => [<<"https://login.example.org">>]}, origin_mismatch},
        {R, E#{algorithms => [-257]}, {credential_public_key, algorithm_not_offered}},
        {R, E#{algorithms => []}, invalid_expectations},
        {R, E#{algorithms => [-7 | invalid]}, invalid_expectations},
        {R, maps:remove(algorithms, E), invalid_expectations},
        {R, E#{user_verification => false}, invalid_expectations}
    ]].

invalid_key_test() ->
    <<Hash:32/binary, _, Rest/binary>> = auth_data(),
    ?assertEqual({error, rp_id_mismatch}, verify(<<0:256, 16#45, Rest/binary>>)),
    <<Prefix:54/binary, _/binary>> = Rest,
    ?assertEqual({error, {credential_public_key, invalid_key}},
                 verify(<<Hash/binary, 16#45, Prefix/binary, 16#a1, 3, 16#26>>)).

credential_record_test() ->
    {R, E} = webauthn_fixtures:registration(),
    Hints = [<<"usb">>, <<"future-transport">>],
    #{user_handle := Owner, rp_id := RP} = E,
    ?assertMatch({ok, #{type := <<"public-key">>, rp_id := RP, user_handle := Owner,
                        uv_initialized := false, transports := Hints}},
        webauthn:verify_registration(R#{transports => Hints, user_handle => <<"ignored">>,
                                       uv_initialized => true}, E#{user_verification => preferred})),
    <<Hash:32/binary, _, Tail/binary>> = auth_data(),
    ?assertMatch({ok, #{uv_initialized := true, transports := []}},
                 verify(<<Hash/binary, 16#45, Tail/binary>>)).

registration_state_test_() ->
    {R, E} = webauthn_fixtures:registration(),
    [?_assertEqual({error, invalid_expectations}, webauthn:verify_registration(R, Invalid))
     || Invalid <- [maps:remove(ceremony, E), E#{ceremony => authentication},
                    maps:remove(user_handle, E), E#{user_handle => <<>>}, E#{user_handle => <<0:520>>}]].

invalid_transport_test_() ->
    {R, E} = webauthn_fixtures:registration(),
    [?_assertEqual({error, invalid_transports},
        webauthn:verify_registration(R#{transports => Hints}, E#{user_verification => preferred}))
     || Hints <- [null, [usb], [<<>>], [<<255>>], [<<0:520>>], [<<"usb">> | invalid],
                  lists:duplicate(17, <<"usb">>)]].

ed25519_test_() ->
    [?_test(ed25519_roundtrip(Alg, Label)) || {Alg, Label} <- [{-8,16#27}, {-19,16#32}]].

ed25519_roundtrip(Alg, Label) ->
    {Public, Private} = crypto:generate_key(eddsa, ed25519),
    Key = <<16#a4,1,1,3,Label,16#20,6,16#21,16#58,32,Public/binary>>,
    <<Hash:32/binary, _:40, Credential:50/binary, _/binary>> = auth_data(),
    {R, E} = webauthn_fixtures:registration(),
    Registration = R#{attestation_object => object(<<Hash/binary,16#4d,0:32,Credential/binary,Key/binary>>)},
    ?assertEqual({error, {credential_public_key, algorithm_not_offered}},
                 webauthn:verify_registration(Registration, E)),
    {ok, #{algorithm := Alg, backup_state := false} = Stored} =
        webauthn:verify_registration(Registration, E#{algorithms => [Alg]}),
    {_, _, Client, _} = webauthn_fixtures:vector(es256),
    Auth = <<Hash/binary,16#1d,0:32>>,
    Sig = crypto:sign(eddsa, none, <<Auth/binary,(crypto:hash(sha256, Client))/binary>>, [Private, ed25519]),
    Assertion = #{type => <<"public-key">>, raw_id => maps:get(raw_id, R), client_data_json => Client,
                  authenticator_data => Auth, signature => Sig},
    Expected = E#{ceremony => authentication, challenge => binary:decode_hex(webauthn_fixtures:challenge(es256))},
    ?assertMatch({ok, #{backup_state := true, counter_status := zero}},
                 webauthn:verify_authentication(Assertion, Stored, Expected)),
    ?assertEqual({error, invalid_signature}, webauthn:verify_authentication(
        Assertion#{authenticator_data => <<Hash/binary,16#0d,0:32>>}, Stored, Expected)).
