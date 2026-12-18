REBAR3 ?= rebar3
NODE ?= node

.PHONY: all compile test eunit browser chrome firefox dialyzer check docs clean

all: compile

compile:
	$(REBAR3) compile

test: eunit

eunit:
	$(REBAR3) eunit

browser: chrome firefox

chrome: compile
	$(NODE) test/browser/run.mjs

firefox: compile
	$(NODE) test/browser/run.mjs firefox

dialyzer:
	$(REBAR3) dialyzer

check: test browser dialyzer

docs:
	$(REBAR3) ex_doc

clean:
	$(REBAR3) clean
