"""Email/password + TOTP MFA flow: success, wrong code, replay, challenge handling, rate limiting.

TOTP budget: the server accepts 3 time-steps and must refuse replays, so each user can spend at most 3 valid
codes per 30 s. The server also locks a USER after 5 failed codes in 60 s (the 429 rule). The tests below are
therefore distributed over users:
    alice (acme admin):    cached bearer + single-use-challenge test (2 valid codes), <=3 failures
    bob   (acme viewer):   cached bearer + wrong-user-code + replay-new-login (3 valid codes), <=3 failures
    carol (globex admin):  cached bearer + typo-then-correct + same-challenge replay (3 valid), <=2 failures
    dan   (globex viewer): never logs in successfully - reserved for the 429 lock-out tests
"""

import time

import pytest
from bugs import BUG_007, BUG_016
from support import ApiClient, fresh_code, totp_at

pytestmark = pytest.mark.api


def start_challenge(anon, user) -> str:
    r = anon.post("/api/auth/login", json={"email": user.email, "password": user.password})
    assert r.status_code == 200, r.text
    return r.json()["challenge_token"]


def submit(anon, challenge, code):
    return anon.post("/api/auth/mfa", json={"challenge_token": challenge, "code": code})


@pytest.mark.parametrize("who", ["acme_admin", "acme_viewer", "globex_admin"])
def test_full_login_flow_yields_working_session_for_each_user(bearer, users, who):
    client, _ = bearer(who)
    me = client.get("/api/auth/me").json()
    u = users[who]
    assert me == {"org_id": u.org_id, "org_name": u.org_name, "role": u.role, "email": u.email}


def test_valid_code_returns_token_shape_and_challenge_is_single_use(anon, users):
    u = users["acme_admin"]
    challenge = start_challenge(anon, u)
    first = submit(anon, challenge, fresh_code(u.totp_secret))
    assert first.status_code == 200
    body = first.json()
    assert body["token_type"] == "bearer"
    assert body["org_id"] == u.org_id and body["role"] == u.role
    assert body["access_token"].count(".") == 1
    # the challenge is burnt: even another *valid* code cannot be used with it
    assert submit(anon, challenge, fresh_code(u.totp_secret)).status_code == 401


MALFORMED = [
    pytest.param("acme_admin", "000000", id="alice-zeros"),
    pytest.param("acme_admin", "abcdef", id="alice-letters"),
    pytest.param("acme_viewer", "12345", id="bob-5-digits"),
    pytest.param("acme_viewer", "1234567", id="bob-7-digits"),
    pytest.param("acme_viewer", "", id="bob-empty"),
    pytest.param("globex_admin", "12 456", id="carol-space"),
]


@pytest.mark.parametrize(("who", "code"), MALFORMED)
def test_wrong_or_malformed_code_is_401(anon, users, who, code):
    r = submit(anon, start_challenge(anon, users[who]), code)
    assert r.status_code == 401


@BUG_016
def test_non_ascii_digit_code_is_rejected_not_a_server_error(anon, users):
    """Six Arabic-Indic digits pass str.isdigit() but are not a valid code: expect 401, never 500."""
    r = submit(anon, start_challenge(anon, users["globex_admin"]), chr(0x0660) * 6)
    assert r.status_code == 401


def test_code_for_another_users_secret_is_rejected(anon, users):
    """Alice's challenge + Bob's valid code must fail: the TOTP secret is per user."""
    alice, bob = users["acme_admin"], users["acme_viewer"]
    r = submit(anon, start_challenge(anon, alice), fresh_code(bob.totp_secret))
    assert r.status_code == 401


def test_unknown_challenge_token_is_401(anon):
    assert submit(anon, "mfa_" + "0" * 32, "123456").status_code == 401


def test_mfa_requires_both_fields(anon):
    assert anon.post("/api/auth/mfa", json={"code": "123456"}).status_code == 422
    assert anon.post("/api/auth/mfa", json={"challenge_token": "x"}).status_code == 422


def test_replaying_the_same_code_on_the_same_challenge_is_401(anon, users):
    u = users["globex_admin"]
    challenge = start_challenge(anon, u)
    code = fresh_code(u.totp_secret)
    assert submit(anon, challenge, code).status_code == 200
    assert submit(anon, challenge, code).status_code == 401


@BUG_007
def test_replayed_code_is_rejected_on_a_new_login(anon, users):
    """Spec: single-use TOTP code, 401 on replayed code. Same code, brand-new challenge => must be 401."""
    u = users["acme_viewer"]
    code = fresh_code(u.totp_secret)
    assert submit(anon, start_challenge(anon, u), code).status_code == 200
    replay = submit(anon, start_challenge(anon, u), code)
    assert replay.status_code == 401, "an eavesdropped code can be reused inside its validity window"


def test_a_typo_does_not_burn_the_challenge(anon, users):
    """One wrong code must not force the user to re-enter the password: the right code still works."""
    u = users["globex_admin"]
    challenge = start_challenge(anon, u)
    assert submit(anon, challenge, "000000").status_code == 401
    assert submit(anon, challenge, fresh_code(u.totp_secret)).status_code == 200


def test_mfa_rate_limit_returns_429_after_repeated_failures(base_url, users):
    """Dedicated user (dan) so the 60 s lock-out cannot disturb other tests. Also valid on an immediate
    re-run, when the account may already be locked."""
    anon = ApiClient(base_url)
    challenge = start_challenge(anon, users["globex_viewer"])
    statuses = [submit(anon, challenge, "000000").status_code for _ in range(8)]
    assert 429 in statuses, statuses
    first_429 = statuses.index(429)
    assert set(statuses[:first_429]) <= {401}
    assert first_429 <= 5, "lock-out must start within 5 failures"
    assert set(statuses[first_429:]) == {429}, "once limited, further attempts stay limited"


def test_lockout_also_blocks_the_correct_code(base_url, users):
    """A limiter that still accepts the right code would not stop a brute-force attack."""
    u = users["globex_viewer"]
    anon = ApiClient(base_url)
    challenge = start_challenge(anon, u)
    for _ in range(6):
        submit(anon, challenge, "000000")
    correct = totp_at(u.totp_secret, int(time.time() // 30))  # computed, not recorded via fresh_code
    assert submit(anon, challenge, correct).status_code == 429
