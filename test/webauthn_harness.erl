%% Test-only RP. Each process owns one RP and serializes verification with
%% storage updates. Sessions and policy decisions come from trusted test code.
-module(webauthn_harness).
-behaviour(gen_server).

-export([start_link/1, session/3, advance/2, issue/3, finish/4, manage/3, credentials/2]).
-export([init/1, handle_call/3, handle_cast/2]).

-record(state, {rp, now = 0, sessions = #{}, pending = #{}, keys = #{}, deleted = #{}}).

start_link(RP) -> gen_server:start_link(?MODULE, RP, []).
session(Pid, Session, Policy) -> gen_server:call(Pid, {session, Session, Policy}).
advance(Pid, Seconds) when is_integer(Seconds), Seconds >= 0 ->
    gen_server:call(Pid, {advance, Seconds}).
issue(Pid, Session, Purpose) -> gen_server:call(Pid, {issue, Session, Purpose}).
finish(Pid, Session, Purpose, Response) ->
    gen_server:call(Pid, {finish, Session, Purpose, Response}).
manage(Pid, Session, Action) -> gen_server:call(Pid, {manage, Session, Action}).
credentials(Pid, Handle) -> gen_server:call(Pid, {credentials, Handle}).

init(RP) ->
    ok = webauthn:validate_rp(RP),
    {ok, #state{rp = RP}}.

handle_cast(_, S) -> {noreply, S}.

%% Replacing session authority (including logout) cancels outstanding work.
handle_call({session, Sid, Policy}, _, #state{sessions = Sessions, pending = Pending} = S) ->
    {reply, ok, S#state{sessions = Sessions#{Sid => Policy}, pending = maps:remove(Sid, Pending)}};
handle_call({advance, Delta}, _, #state{now = Now, pending = Pending} = S) ->
    Live = maps:filter(fun(_, {Expiry, _, _}) -> Expiry > Now + Delta end, Pending),
    {reply, ok, S#state{now = Now + Delta, pending = Live}};
handle_call({credentials, H}, _, S) ->
    {reply, owned(H, S), S};
handle_call({issue, Sid, Purpose}, _, #state{pending = Pending, now = Now} = S) ->
    case options(Purpose, policy(Sid, S), S) of
        {ok, Public, Expected} ->
            Entry = {Now + 300, Purpose, Expected},
            {reply, {ok, Public}, S#state{pending = Pending#{Sid => Entry}}};
        Error -> {reply, Error, S}
    end;
handle_call({finish, Sid, Purpose, Response}, _, #state{pending = Pending} = S) ->
    %% Consume before verification, including malformed and wrong-purpose attempts.
    case maps:take(Sid, Pending) of
        {{_, Purpose, Expected}, Rest} ->
            verify(Purpose, Response, Expected, S#state{pending = Rest});
        _ -> {reply, {error, invalid_ceremony}, S#state{pending = maps:remove(Sid, Pending)}}
    end;
handle_call({manage, Sid, Action}, _, S) ->
    manage_as(policy(Sid, S), Action, S).

policy(Sid, #state{sessions = Sessions, deleted = Deleted}) ->
    case maps:get(Sid, Sessions, undefined) of
        #{impersonating := true} -> denied;
        #{handle := H} when is_map_key(H, Deleted) -> denied;
        Policy -> Policy
    end.

owned(Handle, #state{keys = Keys}) ->
    [C || #{user_handle := H} = C <- maps:values(Keys), H =:= Handle].

options({register, User}, #{handle := H, recent_strong := true}, S) when is_map(User) ->
    webauthn:registration_options(S#state.rp, User#{user_handle => H, exclude_credentials => owned(H, S)});
options(login, anonymous, S) ->
    webauthn:authentication_options(S#state.rp, #{});
options(second_factor, #{handle := H, password_verified := true}, S) ->
    case owned(H, S) of
        [] -> {error, no_credentials};
        Keys -> webauthn:authentication_options(S#state.rp, #{user_handle => H, allow_credentials => Keys})
    end;
options(_, _, _) -> {error, forbidden}.

verify({register, _}, Response, Expected, #state{keys = Keys} = S) ->
    case webauthn:verify_registration(Response, Expected) of
        {ok, #{credential_id := Id}} when is_map_key(Id, Keys) ->
            {reply, {error, duplicate_credential}, S};
        {ok, #{credential_id := Id} = C} ->
            {reply, {ok, Id}, S#state{keys = Keys#{Id => C}}};
        Error -> {reply, Error, S}
    end;
verify(Purpose, #{raw_id := Id} = Response, Expected, #state{keys = Keys} = S) ->
    case maps:get(Id, Keys, undefined) of
        #{user_handle := H} = C ->
            case webauthn:verify_authentication(Response, C, Expected) of
                {ok, #{uv_trusted := true, sign_count := Count, backup_state := Backup}} ->
                    Updated = C#{sign_count => Count, backup_state => Backup},
                    {reply, {ok, Purpose, H}, S#state{keys = Keys#{Id := Updated}}};
                {error, _} = Error -> {reply, Error, S};
                _ -> {reply, {error, additional_factor_required}, S}
            end;
        _ -> {reply, {error, unknown_credential}, S}
    end;
verify(_, _, _, S) -> {reply, {error, invalid_input}, S}.

manage_as(#{handle := H, recent_strong := true}, {revoke, Id}, #state{keys = Keys} = S) ->
    case maps:get(Id, Keys, undefined) of
        #{user_handle := H} -> {reply, ok, S#state{keys = Keys#{Id := revoked}}};
        _ -> {reply, {error, unknown_credential}, S}
    end;
manage_as(#{handle := H, recovery_verified := true}, recover, S) ->
    reset_account(H, S);
manage_as(#{handle := H, recent_strong := true}, delete, #state{deleted = Deleted} = S) ->
    reset_account(H, S#state{deleted = Deleted#{H => true}});
manage_as(_, _, S) -> {reply, {error, forbidden}, S}.

%% Retain ID tombstones so a revoked credential can never change owners.
reset_account(H, #state{keys = Keys, sessions = Sessions, pending = Pending} = S) ->
    Ids = [Id || #{user_handle := Owner, credential_id := Id} <- maps:values(Keys), Owner =:= H],
    Sids = [Sid || {Sid, #{handle := Owner}} <- maps:to_list(Sessions), Owner =:= H],
    {reply, ok, S#state{keys = maps:merge(Keys, maps:from_keys(Ids, revoked)),
                        sessions = maps:without(Sids, Sessions), pending = maps:without(Sids, Pending)}}.
