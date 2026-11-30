#!/usr/bin/env python3
"""Check whether a session issued before a password change still works after it.

Run it against a test account you own. It sends at most two requests per
run (one baseline, one re-check). It does not log in, change passwords, scan,
or retry. You do the password reset yourself in a browser.

Usage:
  1. Log in to your test account, copy the session cookie or bearer token.
  2. Run:  check_reset.py --url URL --token TOKEN --i-own-this --stage before
  3. Reset the password through the "Forgot Password" email flow.
  4. Run the same command with --stage after.

Environment variables (used when the argument is not given):
  CHECK_URL, CHECK_TOKEN, CHECK_COOKIE_NAME, CHECK_I_OWN_THIS=1
"""
import argparse
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

OK_CODES = range(200, 300)
DENY_CODES = (401, 403)


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--url", default=os.environ.get("CHECK_URL"),
                   help="Full URL of an authenticated endpoint on your test app, e.g. https://test.example/api/me")
    p.add_argument("--token", default=os.environ.get("CHECK_TOKEN"),
                   help="Session token issued BEFORE the password change (prefer CHECK_TOKEN so it stays out of shell history)")
    p.add_argument("--cookie-name", default=os.environ.get("CHECK_COOKIE_NAME"),
                   help="Send the token as this cookie instead of a Bearer header")
    p.add_argument("--stage", choices=("before", "after"), required=True,
                   help="'before' confirms the token works; 'after' checks it post-reset")
    p.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default 10)")
    p.add_argument("--i-own-this", action="store_true",
                   default=os.environ.get("CHECK_I_OWN_THIS") == "1",
                   help="Required. Confirms the target is your own account on a system you are allowed to test")
    return p.parse_args(argv)


def fetch(url, token, cookie_name, timeout):
    headers = {"User-Agent": "check_reset/1.0 (authorized self-test)"}
    if cookie_name:
        headers["Cookie"] = f"{cookie_name}={token}"
    else:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None  # a redirect to a login page counts as a denial

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main(argv=None):
    a = parse_args(argv)
    if not a.i_own_this:
        print("Refusing to run: pass --i-own-this (or CHECK_I_OWN_THIS=1) to confirm "
              "this is your own test account and you are allowed to test it.", file=sys.stderr)
        return 2
    if not a.url or not a.token:
        print("Both a URL and a token are required (--url/--token or CHECK_URL/CHECK_TOKEN).", file=sys.stderr)
        return 2
    u = urllib.parse.urlparse(a.url)
    if u.scheme not in ("http", "https") or not u.netloc:
        print("The URL must start with http:// or https://", file=sys.stderr)
        return 2

    try:
        status = fetch(a.url, a.token, a.cookie_name, a.timeout)
    except (urllib.error.URLError, OSError) as e:
        print(f"Request failed: {e}", file=sys.stderr)
        return 2
    print(f"Stage: {a.stage}   HTTP status: {status}")

    if a.stage == "before":
        if status in OK_CODES:
            print("OK: the token works. Now reset the password through the email flow, then run again with --stage after.")
            return 0
        print("INVALID SETUP: the token was not accepted before the reset. Copy a fresh token and retry.")
        return 2

    if status in DENY_CODES:
        print("PASS: the old session was rejected after the password change.")
        return 0
    if status in OK_CODES:
        print("FAIL: the old session is still accepted after the password change (CWE-613).")
        return 1
    print("INCONCLUSIVE: unexpected status. Check the endpoint and token, then retry.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
