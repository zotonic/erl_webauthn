-module(webauthn_options_tests).

-include_lib("eunit/include/eunit.hrl").

-define(ID, <<251, 255>>).
-define(HANDLE, <<255, 0, 254, 1>>).
-define(ORIGIN, <<"https://login.example.org">>).

rp() ->
    #{rp_id => <<"example.org">>, rp_name => <<"Example">>, origins => [?ORIGIN]}.

user() ->
    #{user_handle => ?HANDLE, name => <<"alice">>, display_name => <<"Alíce"/utf8>>}.

check_json(Public, #{challenge := Raw}) ->
    ?assertEqual(Public, json:decode(iolist_to_binary(json:encode(Public)))),
    ?assertEqual(32, byte_size(Raw)),
    ?assertEqual(base64:encode(Raw, #{mode => urlsafe, padding => false}),
                 maps:get(<<"challenge">>, Public)).

registration_defaults_test() ->
    {ok, Public, Expected} = webauthn:registration_options(rp(), user()),
    check_json(Public, Expected),
    ?assertEqual(#{ceremony => registration, user_handle => ?HANDLE, extension_policy => ignore,
                   challenge => maps:get(challenge, Expected), rp_id => <<"example.org">>,
                   origins => [?ORIGIN], algorithms => [-7, -257], user_verification => required}, Expected),
    ?assertEqual(#{
        <<"challenge">> => maps:get(<<"challenge">>, Public), <<"timeout">> => 60000,
        <<"rp">> => #{<<"id">> => <<"example.org">>, <<"name">> => <<"Example">>},
        <<"user">> => #{<<"id">> => <<"_wD-AQ">>, <<"name">> => <<"alice">>,
                        <<"displayName">> => <<"Alíce"/utf8>>},
        <<"pubKeyCredParams">> => [#{<<"type">> => <<"public-key">>, <<"alg">> => -7},
                                   #{<<"type">> => <<"public-key">>, <<"alg">> => -257}],
        <<"excludeCredentials">> => [], <<"attestation">> => <<"none">>,
        <<"authenticatorSelection">> => #{
            <<"residentKey">> => <<"required">>, <<"requireResidentKey">> => true,
            <<"userVerification">> => <<"required">>}
    }, Public).

registration_policy_test() ->
    Options = (user())#{exclude_credentials => [?ID], algorithms => [-257, -7],
                        resident_key => preferred, user_verification => discouraged, timeout => 90000},
    {ok, Public, Expected} = webauthn:registration_options(rp(), Options),
    check_json(Public, Expected),
    ?assertMatch(#{algorithms := [-257,-7], user_verification := discouraged}, Expected),
    ?assertMatch(#{<<"timeout">> := 90000,
                   <<"pubKeyCredParams">> := [#{<<"alg">> := -257}, #{<<"alg">> := -7}],
                   <<"excludeCredentials">> := [#{<<"id">> := <<"-_8">>, <<"type">> := <<"public-key">>}],
                   <<"authenticatorSelection">> := #{<<"residentKey">> := <<"preferred">>,
                       <<"requireResidentKey">> := false, <<"userVerification">> := <<"discouraged">>}}, Public).

discoverable_test() ->
    {ok, Public, Expected} = webauthn:authentication_options(maps:remove(rp_name, rp()), #{}),
    check_json(Public, Expected),
    ?assertEqual(#{<<"challenge">> => maps:get(<<"challenge">>, Public),
                   <<"timeout">> => 60000, <<"rpId">> => <<"example.org">>,
                   <<"allowCredentials">> => [], <<"userVerification">> => <<"required">>}, Public),
    ?assertNot(maps:is_key(user_handle, Expected)),
    ?assertMatch(#{ceremony := authentication, counter_policy := reject, allow_credentials := [], user_verification := required}, Expected),
    {ok, _, Second} = webauthn:authentication_options(rp(), #{}),
    {ok, _, Third} = webauthn:registration_options(rp(), user()),
    ?assertNotEqual(maps:get(challenge, Expected), maps:get(challenge, Second)),
    ?assertNotEqual(maps:get(challenge, Second), maps:get(challenge, Third)).

identified_test() ->
    Options = #{user_handle => ?HANDLE, allow_credentials => [?ID, <<0>>],
                timeout => 45000, user_verification => preferred, counter_policy => report},
    {ok, Public, Expected} = webauthn:authentication_options(rp(), Options),
    check_json(Public, Expected),
    ?assertEqual(#{<<"challenge">> => maps:get(<<"challenge">>, Public),
                   <<"rpId">> => <<"example.org">>, <<"timeout">> => 45000,
                   <<"userVerification">> => <<"preferred">>,
                   <<"allowCredentials">> => [#{<<"type">> => <<"public-key">>, <<"id">> => <<"-_8">>},
                                              #{<<"type">> => <<"public-key">>, <<"id">> => <<"AA">>}]}, Public),
    ?assertMatch(#{user_handle := ?HANDLE, allow_credentials := [?ID, <<0>>],
                   user_verification := preferred, counter_policy := report}, Expected).

client(Type, Public) ->
    iolist_to_binary(json:encode(#{<<"type">> => Type, <<"origin">> => ?ORIGIN,
                                  <<"challenge">> => maps:get(<<"challenge">>, Public)})).

%% Feed the two fresh challenges through a simulated authenticator and the
%% public verifiers. No challenge or policy is copied back from the browser.
roundtrip_test() ->
    {ok, Create, Registration} = webauthn:registration_options(rp(), user()),
    {<<4, X:32/binary, Y:32/binary>>, Private} = crypto:generate_key(ecdh, secp256r1),
    Key = <<16#a5, 1, 2, 3, 16#26, 16#20, 1, 16#21, 16#58, 32, X/binary,
            16#22, 16#58, 32, Y/binary>>,
    Hash = crypto:hash(sha256, <<"example.org">>),
    Data = <<Hash/binary, 16#45, 0:32, 0:128, 2:16, ?ID/binary, Key/binary>>,
    Object = <<16#a3, 16#63, "fmt", 16#64, "none", 16#67, "attStmt", 16#a0,
               16#68, "authData", 16#58, (byte_size(Data)), Data/binary>>,
    Response = #{type => <<"public-key">>, raw_id => ?ID, attestation_object => Object,
                 client_data_json => client(<<"webauthn.create">>, Create)},
    {ok, Credential} = webauthn:verify_registration(Response, Registration),
    Stored = Credential,
    {ok, Get, Authentication} = webauthn:authentication_options(rp(), #{}),
    JSON = client(<<"webauthn.get">>, Get),
    Auth = <<Hash/binary, 5, 1:32>>,
    ClientHash = crypto:hash(sha256, JSON),
    Sig = crypto:sign(ecdsa, sha256, <<Auth/binary, ClientHash/binary>>, [Private, secp256r1]),
    Assertion = #{type => <<"public-key">>, raw_id => ?ID, client_data_json => JSON,
                  user_handle => ?HANDLE, authenticator_data => Auth, signature => Sig},
    ?assertMatch({ok, #{counter_status := increased, sign_count := 1}},
                 webauthn:verify_authentication(Assertion, Stored, Authentication)),
    {ok, _, Other} = webauthn:authentication_options(rp(), #{}),
    ?assertEqual({error, challenge_mismatch}, webauthn:verify_authentication(Assertion, Stored, Other)).

bad_registration_test_() ->
    [?_assertEqual({error, invalid_options}, webauthn:registration_options(rp(), Input))
     || Input <- [#{}, undefined, maps:remove(name, user())] ++
        [(user())#{Field => Value} || {Field, Value} <- [
            {name, <<>>}, {display_name, <<255>>}, {user_handle, <<>>}, {user_handle, <<0:520>>},
            {algorithms, []}, {algorithms, [-7,-7]}, {algorithms, [-37]}, {attestation, direct},
            {resident_key, true}, {exclude_credentials, [<<>>]}, {challenge, <<0:256>>}
        ]]].

bad_authentication_test_() ->
    [?_assertEqual({error, invalid_options}, webauthn:authentication_options(rp(), Options))
     || Options <- [undefined, #{timeout => 0}, #{timeout => 1 bsl 32}, #{user_verification => false},
                    #{allow_credentials => [<<0:8192>>]}, #{allow_credentials => [?ID | bad]},
                    #{user_handle => null}, #{counter_policy => ignore}, #{allow_credential => [?ID]}]].

bad_rp_test_() ->
    [?_test(begin
        ?assertEqual({error, invalid_options}, webauthn:registration_options(RP, user())),
        ?assertEqual({error, invalid_options}, webauthn:authentication_options(RP, #{}))
    end) || RP <- [#{}, (rp())#{origins => []}, (rp())#{origins => [<<"http://example.org">>]},
                   (rp())#{rp_id => <<"other.org">>}, (rp())#{rp_id => 42}]].

transport_hints_test() ->
    Hints = [<<"hybrid">>, <<"internal">>],
    Record = #{credential_id => ?ID, transports => Hints, user_handle => ?HANDLE,
               credential_public_key_cbor => <<"private server state">>},
    Descriptors = [#{<<"type">> => <<"public-key">>, <<"id">> => <<"-_8">>, <<"transports">> => Hints},
                   #{<<"type">> => <<"public-key">>, <<"id">> => <<"AA">>}],
    Items = [Record, <<0>>],
    {ok, Public, Expected} = webauthn:authentication_options(rp(), #{allow_credentials => Items}),
    ?assertEqual(Descriptors, maps:get(<<"allowCredentials">>, Public)),
    ?assertEqual([?ID, <<0>>], maps:get(allow_credentials, Expected)),
    {ok, Creation, _} = webauthn:registration_options(rp(), (user())#{exclude_credentials => Items}),
    ?assertEqual(Descriptors, maps:get(<<"excludeCredentials">>, Creation)),
    ?assertEqual({error, invalid_options},
        webauthn:authentication_options(rp(), #{allow_credentials => [Record#{transports => false}]})).

configuration_test() ->
    ?assertEqual(ok, webauthn:validate_rp(rp())),
    ?assertEqual(ok, webauthn:validate_rp(#{rp_id => <<"localhost">>, origins => [<<"http://localhost:3000">>]})),
    ?assertEqual({error, invalid_rp}, webauthn:validate_rp((rp())#{unexpected => true})),
    ?assertEqual({error, invalid_rp}, webauthn:validate_rp((rp())#{rp_name => <<255>>})),
    lists:foreach(fun(Id) ->
        ?assertEqual({error, invalid_rp_id}, webauthn:validate_rp((rp())#{rp_id => Id}))
    end, [<<"org">>, <<"127.0.0.1">>, <<"0x7f.0x1">>, <<"example.org.">>, <<"example..org">>]),
    ?assertEqual({error, invalid_origins}, webauthn:validate_rp((rp())#{origins => lists:duplicate(33, ?ORIGIN)})),
    ?assertEqual(ok, webauthn:validate_rp((rp())#{origins => lists:duplicate(32, ?ORIGIN)})).

public_suffix_test() ->
    Check = fun(Id) -> Id =:= <<"co.uk">> end,
    RP = (rp())#{is_public_suffix => Check},
    {ok, _, State} = webauthn:registration_options(RP, user()),
    ?assertNot(maps:is_key(is_public_suffix, State)),
    Bad = RP#{rp_id => <<"co.uk">>, origins => [<<"https://site.co.uk">>]},
    ?assertEqual({error, public_suffix}, webauthn:validate_rp(Bad)),
    ?assertEqual({error, invalid_options}, webauthn:registration_options(Bad, user())),
    ?assertEqual({error, invalid_options}, webauthn:authentication_options(Bad, #{})),
    lists:foreach(fun(Provider) ->
        Failed = RP#{is_public_suffix => Provider},
        ?assertEqual({error, suffix_check_failed}, webauthn:validate_rp(Failed)),
        ?assertEqual({error, invalid_options}, webauthn:authentication_options(Failed, #{}))
    end, [fun(_) -> unknown end, fun(_) -> error(unavailable) end]).

option_limits_test() ->
    Ids = lists:duplicate(64, ?ID),
    TooMany = [?ID | Ids],
    ?assertMatch({ok, _, _}, webauthn:registration_options(rp(),
        (user())#{name => binary:copy(<<"a">>, 256), exclude_credentials => Ids})),
    ?assertMatch({ok, _, _}, webauthn:authentication_options(rp(), #{allow_credentials => Ids})),
    lists:foreach(fun(Extra) ->
        ?assertEqual({error, invalid_options}, webauthn:registration_options(rp(), maps:merge(user(), Extra)))
    end, [#{display_name => binary:copy(<<"a">>, 257)}, #{exclude_credentials => TooMany},
          #{extension_policy => allow}]),
    ?assertEqual({error, invalid_options}, webauthn:authentication_options(rp(), #{allow_credentials => TooMany})),
    {ok, Browser, State} = webauthn:authentication_options(rp(), #{extension_policy => reject}),
    ?assertEqual(reject, maps:get(extension_policy, State)),
    ?assertNot(maps:is_key(<<"extensions">>, Browser)).

ed25519_options_test() ->
    Algs = [-19, -8, -7, -257],
    {ok, Public, #{algorithms := Algs}} = webauthn:registration_options(rp(), (user())#{algorithms => Algs}),
    ?assertEqual(Algs, [A || #{<<"alg">> := A} <- maps:get(<<"pubKeyCredParams">>, Public)]),
    ?assertEqual({error, invalid_options}, webauthn:registration_options(rp(), (user())#{algorithms => [-8,-8]})).
