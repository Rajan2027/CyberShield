import json
import math
import re

from backend import lessons
from backend.control_plane import identity as ident
from backend.tests.test_identity import bootstrap

L1, L2 = "learner-aaaa1111", "learner-bbbb2222"


def _answer(item_id, learner):
    """Re-derive the correct answer the way a test author can, from the solution text and check function."""
    item = lessons.BY_ID[item_id]
    return item.build(lessons.rng_for(ident.SECRET, learner, item_id))


def test_every_lesson_builds_and_has_content():
    assert len(lessons.LESSONS) == 8
    for item in lessons.LESSONS:
        ex = item.build(lessons.rng_for("secret", L1, item.id))
        assert item.steps and item.hints and ex.prompt and ex.solution
        assert item.module and item.title and item.minutes > 0


def test_exercises_are_stable_per_learner_and_differ_between_learners():
    differing = 0
    for item in lessons.LESSONS:
        a1 = item.build(lessons.rng_for("secret", L1, item.id))
        a2 = item.build(lessons.rng_for("secret", L1, item.id))
        b = item.build(lessons.rng_for("secret", L2, item.id))
        assert (a1.prompt, a1.shown, a1.solution) == (a2.prompt, a2.shown, a2.solution)
        differing += (a1.prompt, a1.shown) != (b.prompt, b.shown)
    assert differing >= 5  # some lessons can collide by chance, most must not


def test_a_different_secret_changes_the_exercise():
    item = lessons.BY_ID["xor"]
    assert item.build(lessons.rng_for("one", L1, "xor")).shown != item.build(lessons.rng_for("two", L1, "xor")).shown


def test_the_answer_is_never_sent_to_the_browser(identity_client):
    client, _ = identity_client
    for item in lessons.LESSONS:
        r = client.get(f"/api/lessons/{item.id}", params={"learner": L1})
        assert r.status_code == 200
        ex = _answer(item.id, L1)
        body = json.dumps(r.json())
        assert ex.solution not in body
        assert "solution" not in r.json() and "hints" not in r.json()


def test_known_answers_are_accepted_and_wrong_ones_rejected(identity_client):
    client, _ = identity_client

    def check(lesson, answer, learner=L1):
        return client.post(f"/api/lessons/{lesson}/check", json={"answer": answer, "learner": learner}).json()

    # hash: compute independently
    import hashlib
    prompt = client.get("/api/lessons/hash-word", params={"learner": L1}).json()["exercise"]["prompt"]
    word = re.search(r'word "(\w+)"', prompt).group(1)
    good = hashlib.sha256(word.encode()).hexdigest()[:8]
    assert check("hash-word", good)["correct"] is True
    assert check("hash-word", good.upper())["correct"] is True
    r = check("hash-word", "00000000")
    assert r["correct"] is False and "solution" not in r

    # digest id by length
    shown = client.get("/api/lessons/digest-id", params={"learner": L1}).json()["exercise"]["shown"]
    name = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(shown)]
    assert check("digest-id", name)["correct"] is True
    assert check("digest-id", "sha1" if name != "sha1" else "md5")["correct"] is False

    # entropy
    prompt = client.get("/api/lessons/entropy", params={"learner": L1}).json()["exercise"]["prompt"]
    n = int(re.search(r"has (\d+) characters", prompt).group(1))
    size = int(re.search(r"\((\d+) possible", prompt).group(1))
    assert check("entropy", str(round(n * math.log2(size))))["correct"] is True
    assert check("entropy", "9999")["correct"] is False
    assert check("entropy", "lots")["correct"] is False

    # caesar: decrypt shown text by trying every shift
    shown = client.get("/api/lessons/caesar", params={"learner": L1}).json()["exercise"]["shown"]
    plain = next(text for text in (_shift_back(shown, k) for k in range(1, 26)) if text in lessons._PHRASES)
    assert check("caesar", plain)["correct"] is True
    assert check("caesar", "completely wrong")["correct"] is False

    # xor: try all keys
    shown = client.get("/api/lessons/xor", params={"learner": L1}).json()["exercise"]["shown"]
    raw = bytes.fromhex(shown)
    guess = next(bytes(b ^ k for b in raw).decode() for k in range(17, 127) if bytes(b ^ k for b in raw).decode(errors="ignore") in lessons._XOR_WORDS)
    assert check("xor", guess)["correct"] is True

    # rsa
    prompt = client.get("/api/lessons/toy-rsa", params={"learner": L1}).json()["exercise"]["prompt"]
    p, q, e = (int(x) for x in re.search(r"p = (\d+) and q = (\d+), and the public exponent e = (\d+)", prompt).groups())
    d = pow(e, -1, (p - 1) * (q - 1))
    assert check("toy-rsa", str(d))["correct"] is True
    assert check("toy-rsa", str(d + (p - 1) * (q - 1)))["correct"] is True   # any valid inverse
    assert check("toy-rsa", str(d + 1))["correct"] is False

    # code review and dmarc use the choices
    shown = client.get("/api/lessons/spot-bug", params={"learner": L1}).json()["exercise"]["shown"]
    rule = next(r for r, code, _ in lessons._SNIPPETS if code == shown)
    assert check("spot-bug", rule)["correct"] is True
    assert check("spot-bug", "weak-hash" if rule != "weak-hash" else "ecb-mode")["correct"] is False
    shown = client.get("/api/lessons/dmarc", params={"learner": L1}).json()["exercise"]["shown"]
    dom = re.search(r"billing@(\S+)", shown).group(1)
    spf = re.search(r"SPF result:\s+(\w+) \(envelope sender domain: (\S+)\)", shown).groups()
    dk = re.search(r"DKIM result:\s+(\w+)(?: \(signing domain: (\S+)\))?", shown).groups()
    ok = (spf[0] == "pass" and spf[1] == dom) or (dk[0] == "pass" and dk[1] == dom)
    assert check("dmarc", "yes" if ok else "no")["correct"] is True
    assert check("dmarc", "no" if ok else "yes")["correct"] is False


def _shift_back(shown, k):
    return "".join(chr((ord(c.lower()) - 97 - k) % 26 + 97) if c.isalpha() else c for c in shown)


def test_correct_answer_reveals_the_worked_solution(identity_client):
    client, _ = identity_client
    shown = client.get("/api/lessons/digest-id", params={"learner": L1}).json()["exercise"]["shown"]
    name = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(shown)]
    r = client.post("/api/lessons/digest-id/check", json={"answer": name, "learner": L1}).json()
    assert r["correct"] and str(len(shown)) in r["solution"]


def test_hints_come_one_at_a_time(identity_client):
    client, _ = identity_client
    first = client.post("/api/lessons/caesar/hint", json={"number": 1}).json()
    assert first["remaining"] == 1 and first["hint"]
    assert client.post("/api/lessons/caesar/hint", json={"number": 3}).status_code == 404


def test_anonymous_needs_a_learner_id_and_bad_ids_are_refused(identity_client):
    client, _ = identity_client
    assert client.get("/api/lessons/caesar").status_code == 400
    assert client.get("/api/lessons/caesar", params={"learner": "x"}).status_code == 400
    assert client.get("/api/lessons/caesar", params={"learner": "../../etc/passwd"}).status_code == 400
    assert client.get("/api/lessons/nope", params={"learner": L1}).status_code == 404
    assert client.post("/api/lessons/caesar/check", json={"answer": "x" * 500, "learner": L1}).status_code == 422


def test_signed_in_progress_is_saved_and_seen_by_the_instructor(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    PW = "correct horse battery staple"
    client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "sam@example.test", "display_name": "Sam", "role": "viewer", "password": PW})
    sam = {"Authorization": "Bearer " + client.post("/api/auth/login", json={"email": "sam@example.test", "password": PW}).json()["access_token"]}
    shown = client.get("/api/lessons/digest-id", headers=sam).json()["exercise"]["shown"]
    name = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(shown)]
    wrong = "md5" if name != "md5" else "sha1"
    assert client.post("/api/lessons/digest-id/check", headers=sam, json={"answer": wrong}).json()["correct"] is False
    assert client.post("/api/lessons/digest-id/check", headers=sam, json={"answer": name}).json()["correct"] is True
    listed = client.get("/api/lessons", headers=sam).json()
    assert listed["signed_in"] is True and [x["id"] for x in listed["lessons"] if x["done"]] == ["digest-id"]
    progress = client.get(f"/api/organizations/{org}/lessons/progress", headers=headers).json()
    row = next(x for x in progress["learners"] if x["email"] == "sam@example.test")
    assert row["done"] == ["digest-id"] and row["attempts"] == 2
    assert next(x for x in progress["learners"] if x["email"] == "owner@example.test")["done"] == []
    # students cannot see the class
    assert client.get(f"/api/organizations/{org}/lessons/progress", headers=sam).status_code == 403
    # the account id, not a client-supplied learner id, decides the exercise
    again = client.get("/api/lessons/digest-id", headers=sam, params={"learner": L2}).json()["exercise"]["shown"]
    assert again == shown


def test_completion_is_audited_once(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    shown = client.get("/api/lessons/digest-id", headers=headers).json()["exercise"]["shown"]
    name = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(shown)]
    for _ in range(3):
        client.post("/api/lessons/digest-id/check", headers=headers, json={"answer": name})
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert [e["action"] for e in events].count("learning.lesson_completed") == 1


def test_empty_answer_is_wrong(identity_client):
    client, _ = identity_client
    assert client.post("/api/lessons/entropy/check", json={"answer": "   ", "learner": L1}).json()["correct"] is False


def test_in_production_a_viewer_can_do_lessons_but_not_other_writes(identity_client, monkeypatch):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    pw = "correct horse battery staple"
    client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "sam@example.test", "display_name": "Sam", "role": "viewer", "password": pw})
    token = client.post("/api/auth/login", json={"email": "sam@example.test", "password": pw}).json()["access_token"]
    monkeypatch.setattr(ident, "is_production", lambda: True)
    sam = {"Authorization": "Bearer " + token, "X-Organization-ID": org}
    assert client.get("/api/lessons/entropy", headers=sam).status_code == 200
    assert client.post("/api/lessons/entropy/check", headers=sam, json={"answer": "1"}).status_code == 200
    assert client.post("/api/lessons/entropy/hint", headers=sam, json={"number": 1}).status_code == 200
    assert client.post("/api/password/strength", headers=sam, json={"password": "abc"}).status_code == 403
    blocked = client.post(f"/api/organizations/{org}/invitations", headers=sam, json={"email": "z@example.test"})
    assert blocked.status_code == 403
    assert client.get("/api/lessons").status_code == 401  # no token, no lessons in production
