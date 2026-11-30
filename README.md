# Session token still valid after password reset

Notes on a common session management bug: the user changes their password through a "Forgot Password" email flow, but a session that was open before the change keeps working.

I found this while testing a production web application. The program's name and details are withheld under its disclosure rules, so this repo only covers the generic technical issue, how to test for it, and how to fix it. Only test apps you own, local labs, or systems you have written permission to test.

**TL;DR:** a password reset is a signal that the account may be compromised. The server has to end every existing session when the password changes. If a token issued before the reset still returns `200` afterwards, whoever holds a copy keeps access. Fix it by revoking all sessions on reset, server-side.

## Contents

- [What the bug is](#what-the-bug-is)
- [Flow](#flow)
- [Impact](#impact)
- [Severity](#severity)
- [Testing it](#testing-it)
- [The script](#the-script)
- [Fixing it](#fixing-it)
- [References](#references)

## What the bug is

After login the server hands the client a session token: a cookie, or a JWT sent as a bearer token. When the user resets their password, the app should make every token issued under the old password useless.

Many apps only update the stored password hash. Existing sessions are not touched, so a token created before the reset stays valid until it expires. People often use "Forgot Password" precisely because they think someone else has access, so this is the moment the old sessions matter most.

- CWE-613: Insufficient Session Expiration
- OWASP ASVS, Session Management: sessions must be terminated when credentials change
- OWASP Top 10 (2021): A07 Identification and Authentication Failures

## Flow

![Session token still accepted after a password reset](docs/1-flow.png)

## Impact

- A token obtained earlier stays usable after the owner resets the password, so the reset does not cut an attacker off.
- The owner believes the account is secured again when it is not.
- It makes other bugs worse. An XSS or a leaked log that exposes a token does more damage when a password reset does not kill it.

## Severity

The attacker needs a valid token first, so on its own this is rarely high severity. How bad it gets depends on a few things:

| Factor | Lowers severity | Raises severity |
|---|---|---|
| Token lifetime | Minutes | Days, or no expiry |
| What the token can reach | Limited data | Admin, payments, personal data |
| Other protections | Re-auth or MFA for sensitive actions | None |
| Other bugs | No known way to get a token | XSS or token leakage exists |

Typical rating is Low to Medium (CVSS roughly 3 to 5). Many bug bounty programs rate it Low or Informational, and some list it as out of scope, so read the policy first. If you report it, describe a realistic attack path instead of arguing it is critical.

## Testing it

Do this only on an account you created yourself, in an app you own or are explicitly allowed to test. Use two browser sessions of your own account, and do not touch other users' accounts or data.

1. In browser A, log in to your test account.
2. Copy the session cookie or `Authorization` header from an authenticated request (DevTools, Burp Suite or OWASP ZAP).
3. Check it works. A request with that token should return `200` with your data.
4. In browser B, use the "Forgot Password" link, open the email sent to your own test mailbox, and set a new password.
5. Replay the request from step 2 with the old token.

```bash
curl -i https://your-test-app.local/api/profile \
  -H "Authorization: Bearer <OLD_TOKEN>"
```

`401` or `403` means the old session was invalidated. `200` with data means it survived the password change.

Also worth checking: whether a password change from inside the account (not by email) behaves the same, whether refresh tokens survive, and how long the token lives.

JWTs are a classic cause. They are stateless, so the server accepts any token with a valid signature and a future expiry unless you add a server-side check.

## The script

`check_reset.py` sends one request with a token you give it and prints a verdict. Standard library only, Python 3. It does not log in and does not change passwords; you do the reset yourself.

```bash
# 1. before the reset: confirm the token works
export CHECK_TOKEN="<TOKEN_FROM_BEFORE_THE_RESET>"
python3 check_reset.py --url https://my-test-app.example/api/me \
  --stage before --i-own-this

# 2. reset the password through the email flow in a browser

# 3. after the reset: replay the same token
python3 check_reset.py --url https://my-test-app.example/api/me \
  --stage after --i-own-this
```

Use `--cookie-name NAME` if the app uses a session cookie instead of a bearer token. Exit codes: `0` pass, `1` the old token still works (fail), `2` setup problem or inconclusive.

It refuses to run without `--i-own-this`, sends one request per run, does not follow redirects, and has no scanning or brute force.

## Fixing it

- **Revoke on credential change:** when the password is reset or changed, invalidate every session for that user, not only the current one.
- **Server-side sessions:** delete the user's sessions in the same transaction as the password update.
- **JWTs:** store a per-user token version or a `password_changed_at` time and reject tokens issued before it, or keep a denylist of revoked token IDs (`jti`) until they expire.
- **Refresh tokens:** revoke them too.
- **Short access tokens** (5 to 15 minutes) plus refresh tokens you can revoke.
- **Tell the user:** send a notification that the password changed, and offer "log out everywhere".

Minimal logic:

```
on password reset:
    set_password(user, new_hash)
    user.token_version += 1        # or delete all sessions for user

on every request:
    if token.version != user.token_version:
        return 401
```

Add a test that logs in, resets the password, replays the old token and expects `401`.

## References

- OWASP Session Management Cheat Sheet
- OWASP Forgot Password Cheat Sheet
- OWASP ASVS, Session Management chapter
- CWE-613: Insufficient Session Expiration

## License

MIT. See [LICENSE](LICENSE).
