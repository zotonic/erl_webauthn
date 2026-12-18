-module(webauthn_cose_tests).

-include_lib("eunit/include/eunit.hrl").

es256_test() -> check_vector(es256).
rs256_test() -> check_vector(rs256).

check_vector(Algorithm) ->
    {Encoded, Auth, Client, Sig} = webauthn_fixtures:vector(Algorithm),
    Challenge = webauthn_fixtures:challenge(Algorithm),
    Expected = #{ceremony => authentication, challenge => binary:decode_hex(Challenge), rp_id => <<"example.org">>,
                 origins => [<<"https://example.org">>]},
    ?assertMatch({ok, _}, webauthn_client_data:verify(Client, Auth, authentication, Expected)),
    {ok, Key} = webauthn_cose:parse(Encoded),
    {ok, Map} = webauthn_cbor:decode(Encoded),
    ?assertEqual({ok, Key}, webauthn_cose:parse(Map)),
    ?assertEqual(ok, webauthn_cose:verify_assertion(Key, Auth, Client, Sig)),
    Hash = crypto:hash(sha256, Client),
    Data = <<Auth/binary, Hash/binary>>,
    ?assertEqual(ok, webauthn_cose:verify(Key, Data, Sig)),
    ?assertEqual({error, invalid_signature},
                 webauthn_cose:verify_assertion(Key, flip(Auth), Client, Sig)),
    ?assertEqual({error, invalid_signature},
                 webauthn_cose:verify_assertion(Key, Auth, <<Client/binary, " ">>, Sig)),
    lists:foreach(fun(Bad) ->
        ?assertEqual({error, invalid_signature}, webauthn_cose:verify(Key, Data, Bad))
    end, [<<>>, flip(Sig), <<Sig/binary, 0>>, binary:part(Sig, 0, byte_size(Sig) - 1),
          binary:copy(<<0>>, byte_size(Sig))]).

flip(<<First, Rest/binary>>) -> <<(First bxor 1), Rest/binary>>.

key_map(Algorithm) ->
    {Encoded, _, _, _} = webauthn_fixtures:vector(Algorithm),
    {ok, Map} = webauthn_cbor:decode(Encoded),
    Map.

invalid_ec_test_() ->
    EC = key_map(es256),
    {bytes, X} = maps:get(-2, EC),
    [?_assertEqual({error, invalid_key}, webauthn_cose:parse(Map)) ||
        Map <- [EC#{1 => 3}, EC#{3 => -257}, EC#{-1 => 2},
                EC#{-2 => X}, EC#{-2 => {bytes, flip(X)}},
                EC#{-2 => {bytes, <<0:248>>}}, EC#{-3 => {bytes, <<0:264>>}},
                EC#{-3 => {bytes, <<-1:256>>}}, EC#{-3 => true},
                EC#{-4 => {bytes, X}}, EC#{2 => {bytes, <<1>>}},
                maps:remove(3, EC), maps:remove(-3, EC)]].

invalid_rsa_test_() ->
    RSA = key_map(rs256),
    {bytes, N} = maps:get(-1, RSA),
    BadN = [<<>>, <<0, N/binary>>, <<1:2048>>, <<-1:2040>>,
            <<-2:2048>>, <<-1:8200>>],
    BadE = [<<>>, <<0>>, <<1>>, <<2>>, <<0,3>>, <<1:40>>],
    [?_assertEqual({error, invalid_key}, webauthn_cose:parse(Map)) ||
        Map <- [RSA#{1 => 2}, RSA#{3 => -7}, RSA#{-2 => 65537}, RSA#{-1 => N},
                RSA#{-3 => {bytes, <<1>>}}, maps:remove(-2, RSA)]
            ++ [RSA#{-1 => {bytes, Mod}} || Mod <- BadN]
            ++ [RSA#{-2 => {bytes, Exp}} || Exp <- BadE]].

input_test() ->
    {Encoded, _, _, _} = webauthn_fixtures:vector(es256),
    ?assertEqual({error, {cbor, trailing_data}}, webauthn_cose:parse(<<Encoded/binary, 0>>)),
    ?assertEqual({error, {cbor, duplicate_key}}, webauthn_cose:parse(<<16#a2,3,38,3,38>>)),
    ?assertEqual({error, unsupported_algorithm}, webauthn_cose:parse(#{3 => -37})),
    ?assertEqual({error, invalid_key}, webauthn_cose:parse(<<16#80>>)),
    ?assertEqual({error, invalid_key}, webauthn_cose:parse(undefined)).

%% Exercise both the minimum modulus size and explicit PKCS#1 v1.5 padding.
rsa_padding_test() ->
    {[E, N], Private} = crypto:generate_key(rsa, {2048, 65537}),
    {ok, Key} = webauthn_cose:parse(#{1 => 3, 3 => -257, -1 => {bytes, N}, -2 => {bytes, E}}),
    Data = <<"signature test">>,
    Sig = crypto:sign(rsa, sha256, Data, Private),
    PSS = crypto:sign(rsa, sha256, Data, Private, [{rsa_padding, rsa_pkcs1_pss_padding}]),
    ?assertEqual(ok, webauthn_cose:verify(Key, Data, Sig)),
    ?assertEqual({error, invalid_signature}, webauthn_cose:verify(Key, Data, PSS)).

offered_algorithms_test() ->
    EC = key_map(es256),
    RSA = key_map(rs256),
    ?assertMatch({ok, _}, webauthn_cose:parse(EC, [-257, -7])),
    ?assertMatch({ok, _}, webauthn_cose:parse(RSA, [-257])),
    ?assertEqual({error, algorithm_not_offered}, webauthn_cose:parse(EC, [-257])),
    ?assertEqual({error, algorithm_not_offered}, webauthn_cose:parse(RSA, [-7])),
    ?assertEqual({error, invalid_key}, webauthn_cose:parse(#{}, [-7])).

ecdsa_format_test() ->
    {Encoded, Auth, Client, Sig} = webauthn_fixtures:vector(es256),
    {ok, Key} = webauthn_cose:parse(Encoded),
    <<48, 70, 2, 33, 0, R:32/binary, 2, 33, 0, S:32/binary>> = Sig,
    ?assertEqual({error, invalid_signature},
                 webauthn_cose:verify_assertion(Key, Auth, Client, <<R/binary, S/binary>>)),
    {<<4, X:32/binary, Y:32/binary>>, _} = crypto:generate_key(ecdh, secp256r1),
    {ok, Other} = webauthn_cose:parse(#{1 => 2, 3 => -7, -1 => 1,
                                       -2 => {bytes, X}, -3 => {bytes, Y}}),
    ?assertEqual({error, invalid_signature}, webauthn_cose:verify_assertion(Other, Auth, Client, Sig)).

%% RFC 8032 section 7.1, test 1. Pure Ed25519 signs the empty message.
ed25519_vector_test() ->
    Public = binary:decode_hex(<<"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a">>),
    Sig = binary:decode_hex(<<"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b">>),
    lists:foreach(fun({Alg, Other}) ->
        Map = #{1 => 1, 3 => Alg, -1 => 6, -2 => {bytes, Public}},
        {ok, Key} = webauthn_cose:parse(Map, [Alg]),
        ?assertEqual({error, algorithm_not_offered}, webauthn_cose:parse(Map, [Other])),
        ?assertEqual(ok, webauthn_cose:verify(Key, <<>>, Sig)),
        ?assertEqual({error, invalid_signature}, webauthn_cose:verify(Key, <<1>>, Sig)),
        lists:foreach(fun(Bad) ->
            ?assertEqual({error, invalid_signature}, webauthn_cose:verify(Key, <<>>, Bad))
        end, [<<0:512>>, binary:part(Sig, 0, 63), <<Sig/binary, 0>>]),
        lists:foreach(fun(Bad) ->
            ?assertEqual({error, invalid_key}, webauthn_cose:parse(Bad))
        end, [Map#{1 => 2}, Map#{-1 => 7}, Map#{-2 => Public}, Map#{-4 => {bytes, Public}},
              Map#{-2 => {bytes, <<0:248>>}}, Map#{-2 => {bytes, <<0:264>>}}])
    end, [{-8, -19}, {-19, -8}]).

ed25519_invalid_points_test() ->
    P = (1 bsl 255) - 19,
    Order8 = binary:decode_unsigned(binary:decode_hex(
        <<"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05">>), little),
    lists:foreach(fun(Y) ->
        Public = <<Y:256/little>>,
        ?assertEqual({error, invalid_key},
            webauthn_cose:parse(#{1 => 1, 3 => -8, -1 => 6, -2 => {bytes, Public}}))
    end, [Y bor (Sign bsl 255) || Sign <- [0,1], Y <- [0,1,2,P-1,P,P+1,Order8,P-Order8]]).
