-module(webauthn_cbor_tests).

-include_lib("eunit/include/eunit.hrl").

%% RFC 8949 Appendix A examples and the boundaries of each argument width.
values_test_() ->
    [{Hex, ?_assertEqual({ok, Value}, webauthn_cbor:decode(binary:decode_hex(list_to_binary(Hex))))}
     || {Hex, Value} <- [
        {"00", 0}, {"17", 23}, {"1818", 24}, {"18ff", 255},
        {"190100", 256}, {"19ffff", 65535}, {"1a00010000", 65536},
        {"1affffffff", 4294967295}, {"1b0000000100000000", 4294967296},
        {"1bffffffffffffffff", 18446744073709551615},
        {"20", -1}, {"37", -24}, {"3818", -25}, {"3903e7", -1000},
        {"3bffffffffffffffff", -18446744073709551616},
        {"40", {bytes, <<>>}}, {"42ff00", {bytes, <<255,0>>}},
        {"60", <<>>}, {"64f0908591", <<16#10151/utf8>>},
        {"80", []}, {"a0", #{}}, {"83f4f5f6", [false,true,null]},
        {"8301820203820405", [1,[2,3],[4,5]]},
        {"a26161016162820203", #{<<"a">> => 1, <<"b">> => [2,3]}},
        {"a2416101616102", #{{bytes, <<"a">>} => 1, <<"a">> => 2}},
        {"a21818012002", #{24 => 1, -1 => 2}},
        {"a2617a0162616102", #{<<"z">> => 1, <<"aa">> => 2}}
    ]].

invalid_test_() ->
    [{Hex, ?_assertEqual({error, Reason}, webauthn_cbor:decode(binary:decode_hex(list_to_binary(Hex))))}
     || {Reason, Cases} <- [
        {truncated, ["18","1900","1a000000","1b00000000000000","42aa","62aa",
                     "5bffffffffffffffff","81","a1","a101"]},
        {non_minimal, ["1800","1817","1900ff","1a0000ffff","1b00000000ffffffff",
                       "3817","5800","7801ff","9800","b800","a1180100"]},
        {invalid_header, ["1c","1d","1e","1f","ff"]},
        {indefinite_length, ["5fff","7fff","9fff","bfff"]},
        {unsupported_type, ["c000","e0","f7","f800","f93c00","fa00000000","fb0000000000000000"]},
        {invalid_utf8, ["61ff","61c2","62c080","63eda080","64f4908080","a161ff00"]},
        {invalid_key, ["a18000","a1a000"]},
        {duplicate_key, ["a201000101","a2616100616101","81a220002001"]},
        {unordered_keys, ["a202000100","a2616200616100","a22000181800","a262616100617a00"]},
        {trailing_data, ["0001","a0a0","f6ff"]}
    ], Hex <- Cases].

%% W3C WebAuthn §6.5.1, example P-256 COSE key.
credential_key() ->
    binary:decode_hex(<<"a5010203262001215820"
        "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
        "225820"
        "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c">>).

credential_key_test() ->
    Key = credential_key(),
    Extensions = <<16#a1, 16#6b, "credProtect", 2>>,
    Data = <<Key/binary, Extensions/binary>>,
    ?assertEqual({error, trailing_data}, webauthn_cbor:decode(Data)),
    {ok, Decoded, Extensions} = webauthn_cbor:decode_next(Data),
    ?assertMatch(#{1 := 2, 3 := -7, -1 := 1,
                   -2 := {bytes, <<16#65, _:31/binary>>},
                   -3 := {bytes, <<16#1e, _:31/binary>>}}, Decoded),
    ?assertEqual({ok, #{<<"credProtect">> => 2}}, webauthn_cbor:decode(Extensions)).

truncated_key_test() ->
    Key = credential_key(),
    lists:foreach(fun(N) ->
        ?assertEqual({error, truncated}, webauthn_cbor:decode(binary:part(Key, 0, N)))
    end, lists:seq(0, byte_size(Key) - 1)).

attestation_object_test() ->
    Data = <<16#a3, 16#63, "fmt", 16#64, "none",
             16#67, "attStmt", 16#a0, 16#68, "authData", 16#42, 0, 255>>,
    ?assertEqual({ok, #{<<"fmt">> => <<"none">>, <<"attStmt">> => #{},
                        <<"authData">> => {bytes, <<0,255>>}}}, webauthn_cbor:decode(Data)).

limits_test() ->
    Bytes = binary:copy(<<0>>, 65533),
    Max = <<16#59, 65533:16, Bytes/binary>>,
    ?assertEqual({ok, {bytes, Bytes}}, webauthn_cbor:decode(Max)),
    ?assertEqual({error, input_too_large}, webauthn_cbor:decode_next(<<Max/binary, 0>>)),
    Nested = binary:copy(<<16#81>>, 16),
    ?assertMatch({ok, _}, webauthn_cbor:decode(<<Nested/binary, 0>>)),
    ?assertEqual({error, depth_limit}, webauthn_cbor:decode(<<Nested/binary, 16#a0>>)),
    ?assertEqual({ok, lists:duplicate(1024, 0)}, webauthn_cbor:decode(<<16#99, 1024:16, 0:8192>>)),
    ?assertEqual({error, collection_limit}, webauthn_cbor:decode(<<16#99, 1025:16>>)),
    ?assertEqual({error, collection_limit}, webauthn_cbor:decode(<<16#b9, 1025:16>>)).

invalid_input_test() ->
    lists:foreach(fun(Input) ->
        ?assertEqual({error, invalid_input}, webauthn_cbor:decode(Input))
    end, [undefined, [], #{}, 0, <<1:1>>]).

%% Exercise every initial byte with reproducible arbitrary payloads.
arbitrary_input_test() ->
    rand:seed(exsss, {17, 42, 83}),
    lists:foreach(fun(Header) ->
        lists:foreach(fun(N) ->
            Data = <<Header, (rand:bytes(N))/binary>>,
            case webauthn_cbor:decode_next(Data) of
                {ok, Value, Rest} ->
                    Size = byte_size(Data) - byte_size(Rest),
                    ?assert(Size > 0),
                    <<Item:Size/binary, Rest/binary>> = Data,
                    ?assertEqual({ok, Value}, webauthn_cbor:decode(Item));
                {error, Reason} ->
                    ?assert(is_atom(Reason))
            end
        end, lists:seq(0, 32))
    end, lists:seq(0, 255)).
