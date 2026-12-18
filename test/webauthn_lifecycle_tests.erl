-module(webauthn_lifecycle_tests).
-include_lib("eunit/include/eunit.hrl").
-define(H, webauthn_harness).
-define(USER, #{name => <<"alice">>, display_name => <<"Alice">>}).
-define(REG, {register, ?USER}).
-define(ID, <<"key">>).
-define(A, <<"alice-handle">>).
-define(B, <<"bob-handle">>).

harness_test_() ->
    {foreach, fun setup/0, fun gen_server:stop/1,
        [fun(P) -> ?_test(Test(P)) end || Test <- [
            fun binding/1, fun enrollment/1, fun replay/1, fun updates/1,
            fun recovery/1, fun removal/1, fun first_uv/1
        ]]}.

setup() ->
    {ok, P} = ?H:start_link(#{rp_id => <<"example.org">>, rp_name => <<"Example">>,
                              origins => [<<"https://example.org">>]}),
    ok = ?H:session(P, a, #{handle => ?A, recent_strong => true}),
    ok = ?H:session(P, b, #{handle => ?B, recent_strong => true}),
    P.

binding(P) ->
    {ok, _} = ?H:issue(P, a, ?REG),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, b, ?REG, #{})),
    ?assertEqual({error, invalid_input}, ?H:finish(P, a, ?REG, #{})),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, ?REG, #{})),
    {ok, _} = ?H:issue(P, a, ?REG),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, login, #{})),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, ?REG, #{})),
    {ok, _} = ?H:issue(P, a, ?REG),
    ok = ?H:advance(P, 300),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, ?REG, #{})),
    {ok, _} = ?H:issue(P, a, ?REG),
    ok = ?H:session(P, a, anonymous),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, ?REG, #{})).

enrollment(P) ->
    lists:foreach(fun(Policy) ->
        ok = ?H:session(P, bad, Policy),
        ?assertEqual({error, forbidden}, ?H:issue(P, bad, ?REG)),
        ?assertEqual({error, forbidden}, ?H:manage(P, bad, delete))
    end, [anonymous, #{handle => ?A}, #{handle => ?A, impersonating => true, recent_strong => true}]),
    {Pub, _} = crypto:generate_key(ecdh, secp256r1),
    Attempts = [begin
        {ok, Options} = ?H:issue(P, Sid, ?REG),
        Response = registration(Options, Pub, 16#45),
        fun() -> ?H:finish(P, Sid, ?REG, Response) end
    end || Sid <- [a, b]],
    ?assertEqual([{error, duplicate_credential}, {ok, ?ID}], race(Attempts)),
    ?assertEqual(1, length(?H:credentials(P, ?A) ++ ?H:credentials(P, ?B))).

replay(P) ->
    Key = enroll(P, ?REG, 16#45),
    Finish = assertion(P, Key, sid, 0),
    Results = race(lists:duplicate(12, Finish)),
    ?assertEqual(lists:duplicate(11, {error, invalid_ceremony}) ++ [{ok, login, ?A}], Results).

updates(P) ->
    Key = enroll(P, ?REG, 16#45),
    Results = race([assertion(P, Key, Sid, 1) || Sid <- [one, two]]),
    ?assertEqual([{error, counter_anomaly}, {ok, login, ?A}], Results),
    Older = assertion(P, Key, three, 2),
    Newer = assertion(P, Key, four, 3),
    ?assertEqual({ok, login, ?A}, Newer()),
    ?assertEqual({error, counter_anomaly}, Older()),
    ?assertMatch([#{sign_count := 3}], ?H:credentials(P, ?A)).

recovery(P) ->
    Key = enroll(P, ?REG, 16#45),
    Finish = assertion(P, Key, sid, 1),
    {ok, _} = ?H:issue(P, a, ?REG),
    ?assertEqual({error, forbidden}, ?H:manage(P, a, recover)),
    ok = ?H:session(P, recovery, #{handle => ?A, recovery_verified => true}),
    ok = ?H:manage(P, recovery, recover),
    ?assertEqual({error, forbidden}, ?H:manage(P, recovery, recover)),
    ?assertEqual({error, invalid_ceremony}, ?H:finish(P, a, ?REG, #{})),
    ?assertEqual({error, unknown_credential}, Finish()),
    ?assertEqual([], ?H:credentials(P, ?A)),
    ?assertEqual({error, forbidden}, ?H:issue(P, a, ?REG)),
    ok = ?H:session(P, fresh, #{handle => ?A, recent_strong => true}),
    ?assertMatch({ok, _}, ?H:issue(P, fresh, ?REG)).

removal(P) ->
    Key = enroll(P, ?REG, 16#45),
    ?assertEqual({error, unknown_credential}, ?H:manage(P, b, {revoke, ?ID})),
    Finish = assertion(P, Key, sid, 1),
    ok = ?H:manage(P, a, delete),
    ?assertEqual({error, unknown_credential}, Finish()),
    ok = ?H:session(P, a, #{handle => ?A, recent_strong => true}),
    ?assertEqual({error, forbidden}, ?H:issue(P, a, ?REG)),
    {ok, Options} = ?H:issue(P, b, ?REG),
    {Pub, _} = crypto:generate_key(ecdh, secp256r1),
    ?assertEqual({error, duplicate_credential}, ?H:finish(P, b, ?REG, registration(Options, Pub, 16#45))).

first_uv(P) ->
    Key = enroll(P, {register, maps:put(user_verification, preferred, ?USER)}, 16#41),
    Finish = assertion(P, Key, sid, 1),
    ?assertEqual({error, additional_factor_required}, Finish()),
    ?assertMatch([#{sign_count := 0, uv_initialized := false}], ?H:credentials(P, ?A)).

%% Release all callers together. Each result must come from its own worker.
race(Attempts) ->
    Parent = self(),
    Workers = [spawn_link(fun() -> receive go -> Parent ! {self(), F()} end end) || F <- Attempts],
    [Pid ! go || Pid <- Workers],
    lists:sort([receive {Pid, Result} -> Result after 2000 -> error(timeout) end || Pid <- Workers]).

enroll(P, Purpose, Flags) ->
    {Public, Private} = crypto:generate_key(ecdh, secp256r1),
    {ok, Options} = ?H:issue(P, a, Purpose),
    {ok, ?ID} = ?H:finish(P, a, Purpose, registration(Options, Public, Flags)),
    Private.

registration(Options, <<4, X:32/binary, Y:32/binary>>, Flags) ->
    Key = <<16#a5,1,2,3,16#26,16#20,1,16#21,16#58,32,X/binary,16#22,16#58,32,Y/binary>>,
    Data = <<(rp_hash())/binary,Flags,0:32,0:128,3:16,"key",Key/binary>>,
    Object = <<16#a3,16#63,"fmt",16#64,"none",16#67,"attStmt",16#a0,
               16#68,"authData",16#58,(byte_size(Data)),Data/binary>>,
    #{type => <<"public-key">>, raw_id => ?ID, attestation_object => Object,
      client_data_json => client(<<"webauthn.create">>, Options)}.

assertion(P, Private, Sid, Count) ->
    ok = ?H:session(P, Sid, anonymous),
    {ok, Options} = ?H:issue(P, Sid, login),
    Client = client(<<"webauthn.get">>, Options),
    Data = <<(rp_hash())/binary,5,Count:32>>,
    Signed = <<Data/binary,(crypto:hash(sha256, Client))/binary>>,
    Signature = crypto:sign(ecdsa, sha256, Signed, [Private, secp256r1]),
    R = #{type => <<"public-key">>, raw_id => ?ID, user_handle => ?A,
          client_data_json => Client, authenticator_data => Data, signature => Signature},
    fun() -> ?H:finish(P, Sid, login, R) end.

rp_hash() -> crypto:hash(sha256, <<"example.org">>).

client(Type, #{<<"challenge">> := Challenge}) ->
    iolist_to_binary(json:encode(#{type => Type, challenge => Challenge, origin => <<"https://example.org">>})).
