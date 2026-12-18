%% Reproducible property tests using only OTP. Each generator produces the
%% expected value alongside its encoding, independently of the parser.
-module(webauthn_properties_tests).
-include_lib("eunit/include/eunit.hrl").

properties_test_() ->
    [{Name, {timeout, 30, fun() -> check(Property) end}}
     || {Name, Property} <- [
        {"CBOR values consume exactly one item", fun cbor/0},
        {"Non-minimal integers never decode", fun non_minimal/0},
        {"Authenticator sections have exact boundaries", fun authenticator/0},
        {"Arbitrary parser input has a controlled result", fun arbitrary/0}
    ]].

check(Property) ->
    rand:seed(exsss, {110, 73, 917}),
    lists:foreach(fun(I) ->
        try Property()
        catch Class:Reason:Stack -> erlang:raise(Class, {iteration, I, Reason}, Stack)
        end
    end, lists:seq(1, 1000)).

cbor() ->
    {Encoded, Value} = item(4),
    Tail = rand:bytes(rand:uniform(20)),
    ?assertEqual({ok, Value}, webauthn_cbor:decode(Encoded)),
    ?assertEqual({ok, Value, Tail}, webauthn_cbor:decode_next(<<Encoded/binary, Tail/binary>>)),
    ?assertEqual({error, trailing_data}, webauthn_cbor:decode(<<Encoded/binary, Tail/binary>>)),
    ?assertMatch({error, _}, webauthn_cbor:decode(truncate(Encoded))).

item(Depth) ->
    N = rand:uniform(24) - 1,
    case rand:uniform(if Depth > 0 -> 6; true -> 4 end) of
        1 -> {<<N>>, N};
        2 -> {<<1:3,N:5>>, -1-N};
        3 ->
            Bytes = rand:bytes(N),
            {<<2:3,N:5,Bytes/binary>>, {bytes, Bytes}};
        4 ->
            Text = binary:copy(<<"a">>, N),
            {<<3:3,N:5,Text/binary>>, Text};
        5 ->
            Items = [item(Depth-1) || _ <- lists:seq(1, N rem 5)],
            {Binaries, Values} = lists:unzip(Items),
            {iolist_to_binary([16#80 + length(Items) | Binaries]), Values};
        6 ->
            {Binary, Value} = item(Depth-1),
            {<<16#a1, N, Binary/binary>>, #{N => Value}}
    end.

non_minimal() ->
    Major = rand:uniform(2) - 1,
    {Info, Width, Max} = lists:nth(rand:uniform(4),
        [{24,8,24}, {25,16,256}, {26,32,65536}, {27,64,1 bsl 32}]),
    N = rand:uniform(Max) - 1,
    ?assertEqual({error, non_minimal}, webauthn_cbor:decode(<<Major:3,Info:5,N:Width>>)).

authenticator() ->
    Hash = rand:bytes(32),
    Count = rand:uniform(1 bsl 32) - 1,
    Flags = lists:nth(rand:uniform(6), [1,5,9,13,25,29]),
    Assertion = <<Hash/binary, Flags, Count:32>>,
    ?assertMatch({ok, #{rp_id_hash := Hash, sign_count := Count}},
                 webauthn_auth_data:parse(Assertion, authentication)),
    ?assertEqual({error, trailing_data}, webauthn_auth_data:parse(<<Assertion/binary,0>>)),
    Aaguid = rand:bytes(16),
    Id = rand:bytes(rand:uniform(1023)),
    {Key, _, _, _} = webauthn_fixtures:vector(es256),
    {Encoded, Value} = item(3),
    Registration = <<Hash/binary, (Flags bor 16#c0), Count:32, Aaguid/binary,
                     (byte_size(Id)):16, Id/binary, Key/binary, 16#a1,16#61,"x",Encoded/binary>>,
    ?assertMatch({ok, #{attested_credential_data := #{credential_id := Id,
                       aaguid := Aaguid, credential_public_key_cbor := Key},
                       extensions := #{<<"x">> := Value}}},
                 webauthn_auth_data:parse(Registration, registration)),
    ?assertMatch({error, _}, webauthn_auth_data:parse(truncate(Registration), registration)),
    ?assertEqual({error, unexpected_attested_data},
                 webauthn_auth_data:parse(Registration, authentication)).

truncate(Bytes) ->
    binary:part(Bytes, 0, rand:uniform(byte_size(Bytes)) - 1).

arbitrary() ->
    Bytes = rand:bytes(rand:uniform(2048)),
    lists:foreach(fun(Parser) ->
        case Parser(Bytes) of
            {ok, _} -> ok;
            {error, _} -> ok
        end
    end, [fun webauthn_cbor:decode/1, fun webauthn_auth_data:parse/1, fun webauthn_cose:parse/1]).
