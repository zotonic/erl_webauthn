-module(webauthn_auth_data_tests).

-include_lib("eunit/include/eunit.hrl").

%% WebAuthn Level 3 section 16.2, ES256 credential with no attestation.
registration() ->
    {#{attestation_object := Object}, _} = webauthn_fixtures:registration(),
    {ok, #{<<"authData">> := {bytes, Data}}} = webauthn_cbor:decode(Object),
    Data.

w3c_test() ->
    Assertion = binary:decode_hex(<<"bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000">>),
    <<Hash:32/binary, _/binary>> = Assertion,
    {ok, Auth} = webauthn_auth_data:parse(Assertion, authentication),
    ?assertEqual(#{
        rp_id_hash => Hash, sign_count => 0,
        user_present => true, user_verified => false,
        backup_eligible => true, backup_state => true,
        attested_credential_data => undefined, extensions => undefined
    }, Auth),
    {ok, Reg} = webauthn_auth_data:parse(registration(), registration),
    #{attested_credential_data := Credential} = Reg,
    ?assertEqual(Auth#{attested_credential_data => Credential}, Reg),
    ?assertEqual(binary:decode_hex(<<"8446ccb9ab1db374750b2367ff6f3a1f">>),
                 maps:get(aaguid, Credential)),
    ?assertEqual(binary:decode_hex(<<"f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4">>),
                 maps:get(credential_id, Credential)),
    ?assertMatch(#{credential_public_key := #{1 := 2, 3 := -7, -1 := 1},
                   credential_public_key_cbor := <<16#a5, _:76/binary>>}, Credential).

extensions_test() ->
    Ext = <<16#a1, 16#6b, "credProtect", 2>>,
    <<Hash:32/binary, Flags, Rest/binary>> = registration(),
    Combined = <<Hash/binary, (Flags bor 16#80), Rest/binary, Ext/binary>>,
    {ok, Reg} = webauthn_auth_data:parse(registration()),
    Expected = #{<<"credProtect">> => 2},
    ?assertEqual({ok, Reg#{extensions => Expected}}, webauthn_auth_data:parse(Combined)),
    ?assertMatch({ok, #{extensions := Expected, attested_credential_data := undefined}},
                 webauthn_auth_data:parse(<<0:256, 16#85, 0:32, Ext/binary>>, authentication)).

flags_and_counter_test() ->
    ?assertMatch({ok, #{user_present := false, user_verified := false, sign_count := 16#ffffffff}},
                 webauthn_auth_data:parse(<<0:256, 0, 16#ffffffff:32>>)),
    ?assertMatch({ok, #{user_present := true, user_verified := true, sign_count := 16#01020304,
                        backup_eligible := true, backup_state := false}},
                 webauthn_auth_data:parse(<<0:256, 13, 1, 2, 3, 4>>)),
    ?assertEqual({error, unexpected_attested_data}, webauthn_auth_data:parse(registration(), authentication)),
    ?assertEqual({error, missing_attested_data}, webauthn_auth_data:parse(<<0:296>>, registration)).

credential_length_test() ->
    {ok, #{attested_credential_data := #{credential_public_key_cbor := Key}}} =
        webauthn_auth_data:parse(registration()),
    Prefix = <<0:256, 16#41, 0:32, 0:128>>,
    ?assertMatch({ok, _}, webauthn_auth_data:parse(<<Prefix/binary, 1023:16, 0:8184, Key/binary>>)),
    lists:foreach(fun(N) ->
        ?assertEqual({error, invalid_credential_id_length},
                     webauthn_auth_data:parse(<<Prefix/binary, N:16, 0:N/unit:8, Key/binary>>))
    end, [0, 1024, 4096]).

truncation_test() ->
    Data = registration(),
    lists:foreach(fun(N) ->
        ?assertMatch({error, _}, webauthn_auth_data:parse(binary:part(Data, 0, N)))
    end, lists:seq(0, byte_size(Data) - 1)).

invalid_test_() ->
    Prefix = <<0:256, 16#40, 0:32, 0:128, 1:16, 42>>,
    ED = <<0:256, 16#80, 0:32>>,
    Reg = registration(),
    [?_assertEqual({error, Reason}, webauthn_auth_data:parse(Input)) ||
        {Input, Reason} <- [
            {undefined, invalid_input},
            {<<0:1>>, invalid_input},
            {binary:copy(<<0>>, 65537), input_too_large},
            {<<0:256, 2, 0:32>>, reserved_flags},
            {<<0:256, 32, 0:32>>, reserved_flags},
            {<<0:256, 16#11, 0:32>>, invalid_backup_flags},
            {<<0:296, 0>>, trailing_data},
            {<<Reg/binary, 16#a0>>, trailing_data},
            {<<Prefix/binary, 16#80>>, invalid_public_key},
            {<<Prefix/binary, 16#a0>>, invalid_public_key},
            {<<Prefix/binary, 16#a2, 1, 2, 1, 3>>, {public_key, duplicate_key}},
            {ED, {extensions, truncated}},
            {<<ED/binary, 16#80>>, invalid_extensions},
            {<<ED/binary, 16#a1, 1, 2>>, invalid_extensions},
            {<<ED/binary, 16#a1, 16#41, 1, 2>>, invalid_extensions},
            {<<ED/binary, 16#a0, 0>>, {extensions, trailing_data}},
            {<<ED/binary, 16#bf>>, {extensions, indefinite_length}}
        ]].
