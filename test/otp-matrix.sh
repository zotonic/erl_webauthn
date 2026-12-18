#!/bin/sh
# Run from the repository root with one or more local OTP installation roots.
set -eu
if [ "$#" -eq 0 ]; then
    echo "Usage: sh test/otp-matrix.sh OTP_ROOT [OTP_ROOT ...]" >&2
    exit 2
fi
for root in "$@"; do
    (
        test -x "$root/bin/erl" && test -x "$root/bin/escript" || {
            echo "Missing Erlang installation at $root" >&2
            exit 1
        }
        export PATH="$root/bin:$PATH"
        release=$(erl -noshell -eval 'io:put_chars(erlang:system_info(otp_release)), halt().')
        export REBAR_BASE_DIR="$PWD/_build/otp-$release"
        export REBAR_GLOBAL_CONFIG_DIR="$REBAR_BASE_DIR/global"
        rebar3 version
        rebar3 compile
        rebar3 eunit
        node test/browser/run.mjs
        if [ "${TEST_FIREFOX:-0}" = 1 ]; then
            node test/browser/run.mjs firefox
        fi
    )
done
