#!/usr/bin/env escript
%% The browser runner exchanges one JSON request and response per line.
%% Keep the private ceremony state and stored credential in this process.
-mode(compile).
-include_lib("stdlib/include/assert.hrl").

main([Origin, Algorithm]) -> main([Origin, Algorithm, "full"]);
main([Origin, Algorithm, Profile]) ->
    Build = os:getenv("REBAR_BASE_DIR", "_build"),
    true = code:add_patha(filename:join(Build, "default/lib/erl_webauthn/ebin")),
    CoseId = case Algorithm of
        "ES256" -> -7;
        "RS256" -> -257;
        "Ed25519" -> -8
    end,
    RP = #{rp_id => <<"localhost">>, rp_name => <<"WebAuthn test">>,
           origins => [list_to_binary(Origin)]},
    ok = webauthn:validate_rp(RP),
    ?assertEqual({error, invalid_origins}, webauthn:validate_rp(RP#{origins => [<<"http://other">>]})),
    Handle = crypto:strong_rand_bytes(32),
    User = #{user_handle => Handle, name => <<"alice">>, display_name => <<"Alice">>,
             algorithms => [CoseId]},
    case Profile of
        "full" -> full(RP, User, CoseId);
        _ -> interop(Profile, RP, User, CoseId)
    end.

%% Portable round trip without Chrome-specific negative-test overrides.
interop(Profile, RP, User, CoseId) ->
    USB = lists:member(Profile, ["usb", "physical", "firefox"]),
    Resident = case USB of true -> discouraged; false -> required end,
    {ok, Public, Expected} = webauthn:registration_options(RP, User#{resident_key => Resident}),
    Selection = maps:get(<<"authenticatorSelection">>, Public),
    Options = case USB of
        true -> Public#{<<"authenticatorSelection">> := Selection#{<<"authenticatorAttachment">> => <<"cross-platform">>}};
        false -> Public
    end,
    Created = exchange(create, Options),
    {ok, #{algorithm := CoseId, user_handle := Owner} = Stored} =
        webauthn:verify_registration(credential(Created), Expected),
    case Profile of
        "usb" -> ?assert(lists:member(<<"usb">>, maps:get(transports, Stored)));
        "backup" ->
            #{backup_eligible := true, backup_state := false} = Stored,
            true = exchange(back_up, maps:get(<<"rawId">>, Created));
        _ -> ok
    end,
    Request = case USB of
        true -> #{user_handle => Owner, allow_credentials => [Stored]};
        false -> #{}
    end,
    {Signed, State} = assertion(RP, Request),
    {ok, #{user_handle := Owner, uv_trusted := true} = Result} =
        webauthn:verify_authentication(Signed, Stored, State),
    ?assertEqual({error, challenge_mismatch},
        webauthn:verify_authentication(Signed, Stored, State#{challenge => <<0:256>>})),
    <<First, Rest/binary>> = maps:get(signature, Signed),
    Tampered = Signed#{signature := <<(First bxor 1), Rest/binary>>},
    ?assertEqual({error, invalid_signature}, webauthn:verify_authentication(Tampered, Stored, State)),
    case Profile of
        "backup" ->
            #{backup_eligible := true, backup_state := true} = Result,
            ?assertEqual({error, backup_eligibility_mismatch},
                webauthn:verify_authentication(Signed, Stored#{backup_eligible => false}, State));
        "synced" -> #{backup_eligible := true, backup_state := true} = Result;
        _ -> ok
    end,
    passed(Profile ++ " registration and verified assertion").

full(RP, User, CoseId) ->
    Handle = maps:get(user_handle, User),
    lifecycle(RP, User),
    %% Keep only one discoverable credential available for the next suite.
    true = exchange(clear_credentials, #{}),
    {ok, Public, Expected} = webauthn:registration_options(RP, User),
    %% Exercise an unsolicited client output, without enabling it in the RP.
    Created = exchange(create, Public#{<<"extensions">> => #{<<"credProps">> => true}}),
    #{<<"response">> := #{<<"publicKeyAlgorithm">> := CoseId}} = Created,
    Registration = credential(Created),
    #{client_extensions := #{<<"credProps">> := #{<<"rk">> := true}}} = Registration,
    ?assertEqual({error, unexpected_extensions},
        webauthn:verify_registration(Registration, Expected#{extension_policy => reject})),
    ?assertEqual({error, invalid_expectations},
        webauthn:verify_registration(Registration, Expected#{ceremony => authentication})),
    {ok, Stored} = webauthn:verify_registration(Registration, Expected),
    #{credential_id := Id, type := <<"public-key">>, rp_id := <<"localhost">>,
      user_handle := Handle, user_verified := true, uv_initialized := true,
      algorithm := CoseId, transports := Transports} = Stored,
    ?assert(lists:member(<<"internal">>, Transports)),
    ?assertEqual(undefined, maps:get(authenticator_extensions, Stored)),
    ?assertNot(maps:is_key(client_extensions, Stored)),
    passed("browser credProps output ignored by default and rejected by strict policy"),
    passed("registration binds ceremony, account, RP, UV and transport metadata"),

    {ok, Duplicate, _} = webauthn:registration_options(RP, User#{exclude_credentials => [Stored]}),
    ?assertEqual(#{<<"error">> => <<"InvalidStateError">>}, exchange(create, Duplicate)),
    passed("excluded credential rejected by browser"),

    {Assertion, Discover} = assertion(RP, #{extension_policy => reject}),
    ?assertEqual({error, invalid_input}, webauthn:verify_authentication(
        Assertion#{client_data_json => binary:copy(<<0>>, 65537)}, Stored, Discover)),
    ?assertEqual({error, unexpected_extensions}, webauthn:verify_authentication(
        Assertion#{client_extensions => #{<<"unexpected">> => true}}, Stored, Discover)),
    passed("strict assertion rejects excess client data and unexpected extension output"),
    ?assertEqual(Handle, maps:get(user_handle, Assertion)),
    ?assertEqual({error, invalid_expectations},
        webauthn:verify_authentication(Assertion, Stored, Discover#{ceremony => registration})),
    {ok, First} = webauthn:verify_authentication(Assertion, Stored, Discover),
    #{credential_id := Id, counter_status := increased, sign_count := Count, user_verified := true, uv_trusted := true} = First,
    Updated = Stored#{sign_count => Count, backup_state => maps:get(backup_state, First)},
    passed("discoverable sign-in with user verification"),

    Known = #{user_handle => Handle, allow_credentials => [Stored]},
    {Second, Restricted} = assertion(RP, Known),
    ?assertEqual({error, challenge_mismatch},
                 webauthn:verify_authentication(Assertion, Updated, Restricted)),
    ?assertEqual({error, counter_anomaly},
                 webauthn:verify_authentication(Assertion, Updated, Discover)),
    ?assertMatch({counter_anomaly, #{sign_count := Count, counter_status := anomaly}},
        webauthn:verify_authentication(Assertion, Updated, Discover#{counter_policy => report})),
    passed("wrong challenge rejected and repeated counter handled by policy"),

    {ok, Result} = webauthn:verify_authentication(Second, Updated, Restricted),
    ?assertEqual(increased, maps:get(counter_status, Result)),
    ?assert(maps:get(sign_count, Result) > Count),
    passed("account-specific sign-in advances stored counter"),

    Current = Updated#{sign_count => maps:get(sign_count, Result)},
    reject(missing_uv, user_verification_required, RP, Known, Current),
    passed("missing user verification rejected"),
    reject(invalid_signature, invalid_signature, RP, Known, Current),
    passed("invalid authenticator signature rejected"),
    first_uv(RP, User).

%% Load the same test-only RP used by EUnit, including on a compile-only build.
lifecycle(RP, User) ->
    Source = "test/webauthn_harness.erl",
    {ok, webauthn_harness, Beam} = compile:file(Source, [binary, report_errors, warnings_as_errors]),
    {module, webauthn_harness} = code:load_binary(webauthn_harness, Source, Beam),
    {ok, P} = webauthn_harness:start_link(RP),
    try
        lifecycle(P, crypto:strong_rand_bytes(32), User)
    after
        gen_server:stop(P)
    end.

lifecycle(P, Owner, User) ->
    %% The session's handle overrides any handle supplied with user details.
    Register = {register, User},
    ok = webauthn_harness:session(P, admin, #{handle => Owner, recent_strong => true}),
    {ok, Options} = webauthn_harness:issue(P, admin, Register),
    Created = credential(exchange(create, Options)),
    {ok, Id} = webauthn_harness:finish(P, admin, Register, Created),
    ?assertEqual({error, invalid_ceremony}, webauthn_harness:finish(P, admin, Register, Created)),
    [#{user_handle := Owner, credential_id := Id}] = webauthn_harness:credentials(P, Owner),
    passed("session-bound enrollment consumes its challenge once"),

    ok = webauthn_harness:session(P, guest, anonymous),
    {ok, Request} = webauthn_harness:issue(P, guest, login),
    Signed = credential(exchange(get, Request)),
    ?assertEqual({error, invalid_ceremony}, webauthn_harness:finish(P, other, login, Signed)),
    ?assertEqual({ok, login, Owner}, webauthn_harness:finish(P, guest, login, Signed)),
    ?assertEqual({error, invalid_ceremony}, webauthn_harness:finish(P, guest, login, Signed)),
    passed("discoverable sign-in rejects cross-session use and replay"),

    ?assertEqual({error, forbidden}, webauthn_harness:issue(P, guest, second_factor)),
    Password = #{handle => Owner, password_verified => true},
    ok = webauthn_harness:session(P, step, Password),
    {ok, Restricted} = webauthn_harness:issue(P, step, second_factor),
    Second = credential(exchange(get, Restricted)),
    ?assertEqual({ok, second_factor, Owner}, webauthn_harness:finish(P, step, second_factor, Second)),
    [#{sign_count := Count}] = webauthn_harness:credentials(P, Owner),
    <<_:33/binary, Count:32, _/binary>> = maps:get(authenticator_data, Second),
    passed("account-bound second factor persists the signed counter"),

    {ok, Last} = webauthn_harness:issue(P, step, second_factor),
    Pending = credential(exchange(get, Last)),
    ok = webauthn_harness:manage(P, admin, {revoke, Id}),
    ?assertEqual({error, unknown_credential}, webauthn_harness:finish(P, step, second_factor, Pending)),
    ?assertEqual({error, no_credentials}, webauthn_harness:issue(P, step, second_factor)),
    passed("revocation prevents completion of an outstanding assertion"),

    %% Model a lost device and an independent recovery check by the application.
    true = exchange(clear_credentials, #{}),
    ok = webauthn_harness:session(P, recovery, #{handle => Owner, recovery_verified => true}),
    ok = webauthn_harness:manage(P, recovery, recover),
    ?assertEqual({error, forbidden}, webauthn_harness:issue(P, admin, Register)),
    ok = webauthn_harness:session(P, fresh, #{handle => Owner, recent_strong => true}),
    {ok, Replacement} = webauthn_harness:issue(P, fresh, Register),
    {ok, NewId} = webauthn_harness:finish(P, fresh, Register, credential(exchange(create, Replacement))),
    ?assertNotEqual(Id, NewId),
    {ok, Login} = webauthn_harness:issue(P, guest, login),
    ?assertEqual({ok, login, Owner}, webauthn_harness:finish(P, guest, login, credential(exchange(get, Login)))),
    passed("recovery invalidates old account sessions and allows fresh enrollment").

%% Enroll a separate credential without UV, then require UV on sign-in.
first_uv(RP, User) ->
    Handle = crypto:strong_rand_bytes(32),
    Options = User#{user_handle => Handle, user_verification => preferred},
    {ok, Public, Expected} = webauthn:registration_options(RP, Options),
    Response = credential(exchange(create_without_uv, Public)),
    {ok, #{uv_initialized := false} = Stored} = webauthn:verify_registration(Response, Expected),
    Known = #{user_handle => Handle, allow_credentials => [Stored]},
    {Assertion, State} = assertion(RP, Known),
    {uv_initialization_required, #{uv_trusted := false, uv_initialized := false,
                                   user_verified := true, sign_count := Count}} =
        webauthn:verify_authentication(Assertion, Stored, State),
    %% Simulate the application's independent factor and persisted update.
    Authorized = Stored#{uv_initialized => true, sign_count => Count},
    {Next, Fresh} = assertion(RP, Known),
    ?assertMatch({ok, #{uv_trusted := true}}, webauthn:verify_authentication(Next, Authorized, Fresh)),
    passed("first UV needs additional authorization before a later assertion is trusted").

reject(Action, Reason, RP, Options, Stored) ->
    {ok, Public, State} = webauthn:authentication_options(RP, Options),
    Response = credential(exchange(Action, Public)),
    ?assertEqual({error, Reason}, webauthn:verify_authentication(Response, Stored, State)).

assertion(RP, Options) ->
    {ok, Public, State} = webauthn:authentication_options(RP, Options),
    {credential(exchange(get, Public)), State}.

exchange(Action, Public) ->
    io:put_chars([json:encode(#{action => Action, publicKey => Public}), $\n]),
    json:decode(iolist_to_binary(io:get_line(""))).

credential(#{<<"type">> := Type, <<"rawId">> := Id, <<"response">> := Response,
             <<"clientExtensionResults">> := ClientExtensions}) ->
    Common = #{type => Type, raw_id => decode(Id), client_extensions => ClientExtensions,
               client_data_json => decode(maps:get(<<"clientDataJSON">>, Response))},
    case Response of
        #{<<"attestationObject">> := Object} ->
            Common#{attestation_object => decode(Object), transports => maps:get(<<"transports">>, Response)};
        #{<<"authenticatorData">> := Auth, <<"signature">> := Sig} ->
            Common#{authenticator_data => decode(Auth), signature => decode(Sig),
                    user_handle => decode(maps:get(<<"userHandle">>, Response, null))}
    end;
credential(Other) ->
    error({unexpected_browser_response, Other}).

decode(null) -> null;
decode(Value) -> base64:decode(Value, #{mode => urlsafe, padding => false}).

passed(Name) ->
    io:format(standard_error, "PASS ~s~n", [Name]).
