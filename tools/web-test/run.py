#!/usr/bin/env python3
"""Drives the 3.0 interface in a real browser against a running flamejobd.

Use a throwaway server: this creates accounts, jobs, files, pools and settings.

    pip install playwright
    FJ_WEB__NEXT_UI=true FJ_BOOTSTRAP_PASSWORD=... flamejobd &
    python3 tools/web-test/run.py --url http://127.0.0.1:9443 --password ...

With at least one agent connected (CPU hashcat is enough) it also waits for
passwords to be found; pass --agents to require that. --chrome names a browser
binary when Playwright's own is not installed.
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request

from playwright.sync_api import expect, sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:9443")
ap.add_argument("--password", required=True, help="the superadmin's password")
ap.add_argument("--agents", action="store_true")
ap.add_argument("--chrome")
ap.add_argument("--shots", help="folder for a screenshot when a check fails")
A = ap.parse_args()
RUN = time.strftime("%H%M%S")
XSS = "<img src=x onerror=alert(1)>"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(method, path, body=None, token=None):
    req = urllib.request.Request(A.url + "/api" + path, json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    raw = opener.open(req).read()
    return json.loads(raw) if raw[:1] in (b"{", b"[") else raw


def token(user, password="test-pass-1"):
    return call("POST", "/auth/login", {"username": user, "password": password})["token"]


md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
CHECKS, problems = [], []


def check(fn):
    CHECKS.append(fn)
    return fn


@check
def sign_in_refuses_then_accepts(ui):
    page = ui("none")
    page.get_by_label("User name").fill(OPERATOR)
    page.get_by_label("Password").fill("wrong")
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("alert")).to_contain_text("don't match")
    page.get_by_label("Password").fill("test-pass-1")
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("link", name="Jobs")).to_be_visible()
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_label("Password")).to_be_visible()


@check
def each_role_sees_its_own_places(ui):
    for user, places, new in [(OPERATOR, ["Jobs", "Results", "Files", "Machines", "Settings"], True), (VIEWER, ["Jobs", "Machines", "Settings"], False),
                              (ADMIN, ["Jobs", "Files", "Machines", "Settings"], False)]:
        page = ui(user)
        nav = page.get_by_role("navigation", name="Main")
        expect(nav.get_by_role("link")).to_have_count(len(places))
        for p in places:
            expect(nav.get_by_role("link", name=p)).to_be_visible()
        expect(page.get_by_role("button", name="New job")).to_have_count(1 if new else 0)
        page.close()


def paste_hashes(page, lines, type_name):
    page.goto(A.url + "/next/#/new")
    page.get_by_label("Paste hashes").fill("\n".join(lines))
    box = page.get_by_role("combobox", name="Hash type")
    box.fill(type_name)
    page.get_by_role("option", name=type_name).first.click()
    page.get_by_role("button", name="Next: choose the attack").click()


@check
def wordlist_job_with_a_list_uploaded_on_the_way(ui):
    page = ui(OPERATOR)
    paste_hashes(page, [md5("summer24" + RUN), md5(XSS + RUN), md5("not-in-the-list")], "MD5")
    page.get_by_label("Wordlist", exact=True).wait_for()
    with page.expect_file_chooser() as fc:
        page.get_by_role("button", name="Upload").first.click()
    fc.value.set_files({"name": f"words-{RUN}.txt", "mimeType": "text/plain", "buffer": f"summer24{RUN}\n{XSS}{RUN}\nother\n".encode()})
    expect(page.get_by_label("Wordlist", exact=True).locator("option:checked")).to_contain_text(f"words-{RUN}.txt")
    page.get_by_role("button", name="Next: check and start").click()
    page.get_by_label("Job name").fill(f"Words {RUN}")
    page.get_by_role("button", name="Start job").click()
    expect(page.get_by_role("heading", name=f"Words {RUN}", level=1)).to_be_visible()
    if A.agents:
        expect(page.locator(".detail .state").first).to_have_text("Searched everything", timeout=90000)
        page.get_by_role("tab", name="Passwords").click()
        expect(page.get_by_text(XSS + RUN)).to_be_visible(timeout=20000)


@check
def pattern_job_then_run_it_again_longer(ui):
    page = ui(OPERATOR)
    paste_hashes(page, [md5("zz-never-" + RUN)], "MD5")
    page.get_by_text("Try every combination").click()
    for _ in range(3):
        page.get_by_role("button", name="Digits").click()
    expect(page.get_by_text("3 characters, 1,000 combinations.")).to_be_visible()
    page.get_by_role("button", name="Next: check and start").click()
    page.get_by_label("Job name").fill(f"Pins {RUN}")
    page.get_by_role("button", name="Start job").click()
    expect(page.get_by_role("heading", name=f"Pins {RUN}", level=1)).to_be_visible()
    if A.agents:
        expect(page.locator(".detail .state").first).to_have_text("Searched everything", timeout=90000)
        page.get_by_role("button", name="Run again").click()
    else:
        page.get_by_role("button", name="More actions").click()
        page.get_by_role("menuitem", name="Run again").click()
    box = page.get_by_role("dialog")
    box.get_by_text("Try longer passwords").click()
    box.get_by_label("Longest length").fill("5")
    expect(box.locator(".review")).to_contain_text("110,000")
    box.get_by_label("Name (optional)").fill(f"Pins longer {RUN}")
    box.get_by_role("button", name="Start 2 jobs").click()
    expect(page.get_by_role("heading", name=f"Pins longer {RUN}, 4 characters", level=1)).to_be_visible()
    if A.agents:
        expect(page.locator(".detail .state").first).to_have_text("Searched everything", timeout=90000)
    page.get_by_role("tab", name="History").click()
    expect(page.get_by_role("tabpanel").get_by_text(f"Pins {RUN}")).to_be_visible()


@check
def a_refused_start_keeps_the_sensitive_tick(ui):
    page = ui(OPERATOR)
    page.goto(A.url + "/next/#/new")
    page.get_by_label("Paste hashes").fill(md5("tick" + RUN))
    page.get_by_role("combobox", name="Hash type").fill("1400")
    page.get_by_role("option", name="1400").first.click()
    page.get_by_role("button", name="Next: choose the attack").click()
    page.get_by_role("button", name="Change hashes").click()
    page.wait_for_timeout(1000)
    expect(page.get_by_role("combobox", name="Hash type")).to_have_value("SHA2-256 (1400)")  # a hand-picked type survives detection
    page.get_by_role("combobox", name="Hash type").fill("MD5")
    page.get_by_role("option", name="MD5").first.click()
    page.get_by_role("button", name="Next: choose the attack").click()
    page.get_by_text("Try every combination").click()
    page.get_by_role("textbox", name="Pattern").fill("a b?d")
    page.get_by_role("button", name="Next: check and start").click()
    page.get_by_label("Job name").fill(f"Tick {RUN}")
    page.route("**/api/jobs", lambda r: r.fulfill(status=429, content_type="application/json", body='{"detail":"job limit reached"}') if r.request.method == "POST" else r.continue_())
    page.get_by_role("button", name="Start job").click()
    expect(page.get_by_text("job limit reached")).to_be_visible()
    page.unroute("**/api/jobs")
    page.get_by_role("button", name="Change hashes").click()
    page.get_by_label("These hashes are sensitive").check()
    page.get_by_role("button", name="Next: choose the attack").click()
    page.get_by_role("button", name="Next: check and start").click()
    page.get_by_role("button", name="Start job").click()
    expect(page.get_by_role("heading", name=f"Tick {RUN}", level=1)).to_be_visible()
    expect(page.get_by_text("a b?d", exact=True)).to_be_visible()  # a pattern with a space is shown whole
    t = token(OPERATOR)
    job = next(j for j in call("GET", "/jobs", token=t) if j["name"] == f"Tick {RUN}")
    assert next(h for h in call("GET", "/hashlists", token=t) if h["id"] == job["hashlist_id"])["sensitive"]


@check
def discard_stops_a_start_that_is_under_way(ui):
    page = ui(OPERATOR)
    paste_hashes(page, [md5("discard" + RUN)], "MD5")
    page.get_by_text("Try every combination").click()
    page.get_by_role("textbox", name="Pattern").fill("?d")
    page.get_by_role("button", name="Next: check and start").click()
    page.get_by_label("Job name").fill(f"Discarded {RUN}")
    page.route("**/hashes", lambda r: (page.wait_for_timeout(2000), r.continue_()))
    page.get_by_role("button", name="Start job").click()
    page.get_by_role("button", name="Discard").click()
    page.goto(A.url + "/next/#/new")
    page.get_by_label("Paste hashes").fill("second draft")
    page.wait_for_timeout(3500)
    expect(page.get_by_label("Paste hashes")).to_have_value("second draft")
    assert not any(j["name"] == f"Discarded {RUN}" for j in call("GET", "/jobs", token=token(OPERATOR)))


@check
def web_address_serves_no_metrics_or_agent_endpoints(ui):
    for path in ("/metrics", "/agent/files/00000000-0000-0000-0000-000000000000"):
        try:
            call("GET", path)
            raise AssertionError(f"/api{path} answered")
        except urllib.error.HTTPError as e:
            assert e.code == 404, (path, e.code)
    assert call("GET", "/openapi.json")["servers"][0]["url"] == "/api"


@check
def full_command_is_checked_before_it_runs(ui):
    page = ui(OPERATOR)
    paste_hashes(page, [md5("x" + RUN)], "MD5")
    page.get_by_role("button", name="Type the hashcat command instead").click()
    command = page.get_by_label("Hashcat command")
    nxt = page.get_by_role("button", name="Next: check and start")
    command.fill("-a 3 ?d?d --outfile=/etc/passwd")
    expect(page.get_by_text("This can't run yet")).to_be_visible()
    expect(nxt).to_be_disabled()
    command.fill("-m 1000 -a 3 ?d?d")
    expect(page.get_by_text("Make them the same")).to_be_visible()
    expect(nxt).to_be_disabled()
    command.fill("-a 3 ?d?d")
    expect(page.get_by_text("What machines will run:")).to_be_visible()
    expect(nxt).to_be_enabled()


@check
def rename_and_mark_sensitive(ui):
    t = token(OPERATOR)
    job = next(j for j in call("GET", "/jobs", token=t) if j["name"] == f"Words {RUN}")
    page = ui(OPERATOR, f"jobs/{job['id']}")
    page.get_by_role("button", name="More actions").click()
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Escape")
    expect(page.get_by_role("menu")).to_have_count(0)
    page.get_by_role("button", name="More actions").click()
    page.get_by_role("menuitem", name="Rename").click()
    page.get_by_label("Job name").fill(XSS)
    page.get_by_role("dialog").get_by_role("button", name="Rename").click()
    expect(page.get_by_role("heading", name=XSS, level=1)).to_be_visible()
    page.get_by_label("Sensitive hashlist").check()
    expect(page.get_by_role("status").filter(has_text="Marked sensitive")).to_be_visible()
    assert next(h for h in call("GET", "/hashlists", token=t) if h["id"] == job["hashlist_id"])["sensitive"]


@check
def viewer_gets_no_actions(ui):
    job = call("GET", "/jobs", token=token(VIEWER))[0]
    page = ui(VIEWER, f"jobs/{job['id']}")
    expect(page.get_by_role("tab", name="Overview")).to_be_visible()
    expect(page.get_by_role("tab", name="Passwords")).to_have_count(0)
    expect(page.get_by_role("button", name="More actions")).to_have_count(0)


@check
def files_can_be_added_and_deleted(ui):
    page = ui(ADMIN, "files")
    with page.expect_file_chooser() as fc:
        page.get_by_role("button", name="Upload rule files").click()
    fc.value.set_files([{"name": f"{n}-{RUN}.rule", "mimeType": "text/plain", "buffer": b":\n"} for n in ("one", "two")])
    expect(page.get_by_role("cell", name=f"two-{RUN}.rule", exact=True)).to_be_visible()
    page.get_by_role("button", name=f"Delete one-{RUN}.rule").click()
    page.get_by_role("dialog").get_by_role("button", name="Delete rule file").click()
    expect(page.get_by_role("cell", name=f"one-{RUN}.rule", exact=True)).to_have_count(0)


@check
def machines_and_pools(ui):
    page = ui(ADMIN, "fleet")
    page.get_by_role("button", name="Add a machine").click()
    page.get_by_label("Name of the machine").fill(f"box-{RUN}")
    page.get_by_role("button", name="Get a connection code").click()
    expect(page.get_by_text("FJ_AGENT_CLAIM_TOKEN=")).to_be_visible()
    page.get_by_role("button", name="Done").click()
    page.get_by_label("New pool name").fill(f"pool-{RUN}")
    page.get_by_role("button", name="Create pool").click()
    expect(page.get_by_role("heading", name=f"pool-{RUN}")).to_be_visible()


@check
def api_key_is_shown_once_and_works(ui):
    page = ui(VIEWER, "settings")
    page.get_by_label("What is it for?").fill(f"key-{RUN}")
    page.get_by_role("button", name="Create key").click()
    key = page.locator(".secret code").inner_text()
    assert call("GET", "/auth/me", token=key)["username"] == VIEWER
    page.get_by_role("button", name="I have saved it").click()
    page.get_by_role("button", name=f"Revoke key-{RUN}").click()
    page.get_by_role("dialog").get_by_role("button", name="Revoke key").click()
    expect(page.get_by_role("cell", name="Revoked").first).to_be_visible()


@check
def limited_keys_do_one_thing(ui):
    def status_of(method, path, key):
        try:
            call(method, path, {} if method in ("POST", "PUT", "PATCH") else None, key)
            return 200
        except urllib.error.HTTPError as e:
            return e.code

    page = ui(OPERATOR, "settings")
    keys = {}
    for scope, choice in (("status", "Only read job status"), ("results", "Only collect found passwords"),
                          ("submit", "Only send in hashes and files")):
        page.get_by_label("What is it for?").fill(f"{scope}-{RUN}")
        page.get_by_text(choice).click()
        page.get_by_role("button", name="Create key").click()
        keys[scope] = page.locator(".secret code").inner_text()
        page.get_by_role("button", name="I have saved it").click()
        expect(page.get_by_role("row").filter(has_text=f"{scope}-{RUN}")).to_contain_text("only")
    # Every documented route refuses them, except the one each is for.
    doc = call("GET", "/openapi.json")
    open_to_all = {"/auth/login", "/healthz", "/agent/enroll"}
    own = {"status": ["/status/jobs"], "results": ["/results/feed"], "submit": ["/intake/hashes", "/intake/files"]}
    tried = 0
    for path, methods in doc["paths"].items():
        for method in methods:
            if method not in ("get", "post", "put", "patch", "delete") or path in open_to_all:
                continue
            for scope, key in keys.items():
                if path in own[scope]:
                    continue
                url = path.replace("{name}", "x").replace("{", "").replace("}", "")
                url = "/".join("00000000-0000-0000-0000-000000000000" if part in ("id", "agent_id") else part for part in url.split("/"))
                code = status_of(method.upper(), url + ("?name=x&kind=rule" if "/intake/" in path else ""), key)
                assert code == 403, f"a {scope} key got {code} from {method.upper()} {path}"
                tried += 1
    assert tried > 120, tried
    names = {j["name"] for j in call("GET", "/status/jobs?limit=100", token=keys["status"])}
    assert f"Pins {RUN}" in names and f"Tick {RUN}" not in names, "a sensitive hashlist's job must be left out"
    assert status_of("GET", "/status/jobs?include_sensitive=true", keys["status"]) == 403
    assert f"Tick {RUN}" in {j["name"] for j in call("GET", "/status/jobs?limit=100&include_sensitive=true", token=token(OPERATOR))}
    raw = json.dumps(call("GET", "/status/jobs?limit=100", token=keys["status"]))
    assert "hash_" not in raw and '"summary"' in raw


@check
def results_feed_returns_each_password_once(ui):
    t = token(OPERATOR)
    seen, cursor = [], ""
    while True:
        page = call("GET", f"/results/feed?limit=3&include_sensitive=true&cursor={cursor}", token=t)
        seen += page["items"]
        cursor = page["next_cursor"] or ""
        if not page["has_more"]:
            break
    assert len({x["id"] for x in seen}) == len(seen)
    assert [x["found_at"] for x in seen] == sorted(x["found_at"] for x in seen)
    if A.agents:
        assert len(seen) == sum(h["cracked"] for h in call("GET", "/hashlists", token=t))
        assert any(x["password"] == XSS + RUN for x in seen)
    plain = call("GET", "/results/feed?limit=10000", token=t)["items"]
    assert not any(x["sensitive"] for x in plain)


@check
def pipeline_sends_in_and_collects(ui):
    t = token(OPERATOR)
    key = {s: call("POST", "/auth/api-keys", {"name": f"pipe-{s}-{RUN}", "scope": s}, t) for s in ("submit", "results")}
    made = {k["name"]: k["include_sensitive"] for k in call("GET", "/auth/api-keys", token=t)}
    assert made[f"pipe-results-{RUN}"] and not made[f"pipe-submit-{RUN}"], "a pipeline gets every password unless told not to"

    def send(path, body, idem=None):
        req = urllib.request.Request(A.url + "/api" + path, body.encode(), method="POST", headers={
            "Authorization": "Bearer " + key["submit"]["key"], "Content-Type": "text/plain", **({"Idempotency-Key": idem} if idem else {})})
        try:
            with opener.open(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    words = [f"Pipe{RUN}", f"two words {RUN} "]
    name = f"pipe-{RUN}.txt"
    assert send(f"/intake/files?name={name}&kind=wordlist", "\n".join(words))[0] == 201
    assert send(f"/intake/files?name={name}&kind=wordlist", "\n".join(words))[0] == 200
    assert send(f"/intake/files?name={name}&kind=wordlist", "other")[0] == 409
    assert send("/intake/hashes?name=x&hash_type=0&command=-a+0+missing.txt", md5("x"))[0] == 400
    assert send("/intake/hashes?name=x&hash_type=0", " \n")[0] == 400
    assert send("/intake/hashes?name=x", md5("x"))[0] == 400, "MD5 or NTLM is a guess"
    # Upper case: hashcat reports lower case, and the line must still be found.
    path = f"/intake/hashes?name=Pipe+{RUN}&sensitive=true&command=-m+0+-a+0+{name}"
    body = "\n".join(md5(w).upper() for w in words)
    first, again = send(path, body, f"k-{RUN}"), send(path, body, f"k-{RUN}")
    assert (first[0], again[0]) == (201, 200) and again[1]["repeated"], (first, again)
    assert all(first[1][k] == again[1][k] for k in ("hashlist_id", "job_id", "total")) and first[1]["total"] == 2
    assert sum(h["name"] == f"Pipe {RUN}" for h in call("GET", "/hashlists", token=t)) == 1
    if A.agents:
        feed = f"/results/feed?hashlist_id={first[1]['hashlist_id']}"
        for _ in range(60):
            got = call("GET", feed, token=key["results"]["key"])["items"]
            if len(got) == 2:
                break
            time.sleep(1)
        assert {g["password"] for g in got} == set(words), got


@check
def account_with_a_role(ui):
    page = ui(ADMIN, "settings/accounts")
    expect(page.get_by_label("Superadmin")).to_have_count(0)
    page.get_by_label("User name").fill(f"new-{RUN}")
    page.get_by_role("textbox", name="Password").fill("test-pass-1")
    page.get_by_role("button", name="Create account").click()
    expect(page.get_by_role("status").filter(has_text=f"Created new-{RUN}")).to_be_visible()
    assert call("GET", "/auth/me", token=token(f"new-{RUN}"))["roles"] == ["operator"]


@check
def group_role_pool_and_share_in_one_place(ui):
    page = ui("superadmin", "settings/groups")
    sid = f"S-1-5-21-1-2-3-{int(RUN)}"
    page.get_by_role("button", name="Add a group").click()
    box = page.get_by_role("dialog")
    box.get_by_label("Group SID").fill("nonsense")
    expect(box.get_by_text("doesn't look like a SID")).to_be_visible()
    box.get_by_label("Group SID").fill(sid)
    box.get_by_label("Name (optional)").fill("Red team")
    box.get_by_label("Operator").check()
    box.get_by_label(f"pool-{RUN}").check()
    box.get_by_label("Give this group its own share").check()
    box.get_by_role("spinbutton", name="Weight").fill("200")
    box.get_by_role("button", name="Add group").click()
    row = page.get_by_role("row").filter(has_text=sid)
    expect(row).to_contain_text("operator")
    expect(row).to_contain_text(f"pool-{RUN}")
    expect(row).to_contain_text("weight 200")


@check
def directory_keeps_its_certificate_and_refuses_a_stale_save(ui):
    t = token("superadmin", A.password)
    pem = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"
    cfg = call("GET", "/admin/directory/config", token=t)
    call("PUT", "/admin/directory/config", {**cfg, "servers": ["dc1.test"], "ca_bundle_pem": pem}, t)
    page = ui("superadmin", "settings/directory")
    expect(page.get_by_text("One is stored. Leave empty to keep it.")).to_be_visible()
    page.get_by_label("Search in").fill("DC=test")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_role("status").filter(has_text="Saved")).to_be_visible()
    now = call("GET", "/admin/directory/config", token=t)
    assert now["base_dn"] == "DC=test" and now["has_ca_bundle"], "a save must keep the stored CA certificate"
    call("PUT", "/admin/directory/config", {**now, "base_dn": "DC=other"}, t)
    page.get_by_label("Search in").fill("DC=mine")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_text("Not saved")).to_be_visible()
    expect(page.get_by_label("Search in")).to_have_value("DC=mine")
    page.get_by_role("button", name="Load the current settings").click()
    expect(page.get_by_label("Search in")).to_have_value("DC=other")
    page.get_by_label("Remove the stored CA certificate").check()
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_label("Remove the stored CA certificate")).to_have_count(0)
    assert not call("GET", "/admin/directory/config", token=t)["has_ca_bundle"]


@check
def no_sideways_scrolling(ui):
    job = call("GET", "/jobs", token=token(OPERATOR))[0]
    for width in (1366, 1024, 640, 375):
        page = ui("superadmin", size=(width, 768))
        for place in ("jobs", f"jobs/{job['id']}", "new", "results", "files", "fleet", "settings", "settings/directory", "settings/groups"):
            page.goto(f"{A.url}/next/#/{place}")
            page.wait_for_timeout(350)
            wide = page.evaluate("[document.documentElement, ...document.querySelectorAll('.main,.detail,.page')].some(e => e.clientWidth && e.scrollWidth > e.clientWidth + 1)")
            assert not wide, f"{place} scrolls sideways at {width}px"
        page.close()


if __name__ == "__main__":
    root = token("superadmin", A.password)
    OPERATOR, VIEWER, ADMIN = (f"{r}-{RUN}" for r in ("operator", "viewer", "admin"))
    for name in (OPERATOR, VIEWER, ADMIN):
        call("POST", "/admin/users", {"username": name, "password": "test-pass-1", "roles": [name.split("-")[0]]}, root)
    failed = 0
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=A.chrome, args=["--no-proxy-server"] + (["--no-sandbox"] if A.chrome else []))
        for fn in CHECKS:
            pages = []

            def ui(user, place="", size=(1366, 768)):
                ctx = browser.new_context(viewport={"width": size[0], "height": size[1]})
                page = ctx.new_page()
                page.set_default_timeout(10000)
                page.on("pageerror", lambda e: problems.append(f"{fn.__name__}: {e}"))
                page.on("dialog", lambda d: (problems.append(f"{fn.__name__}: a script ran: {d.message}"), d.dismiss()))
                page.on("console", lambda m: problems.append(f"{fn.__name__}: {m.text}") if "Content Security Policy" in m.text or "TrustedHTML" in m.text else None)
                if user != "none":
                    t = token(user, A.password if user == "superadmin" else "test-pass-1")
                    ctx.add_init_script(f"localStorage.setItem('fj_token', {json.dumps(t)})")
                page.goto(f"{A.url}/next/#/{place}")
                pages.append(page)
                return page

            try:
                fn(ui)
                print("ok    ", fn.__name__)
            except Exception as e:  # noqa: BLE001 - report every check
                failed += 1
                print("FAILED", fn.__name__, "\n      ", str(e).strip()[:1200].replace("\n", "\n       "))
                if A.shots and pages and not pages[-1].is_closed():
                    pages[-1].screenshot(path=f"{A.shots}/{fn.__name__}.png")
            for page in pages:
                if not page.is_closed():
                    page.context.close()
        browser.close()
    for line in problems:
        print("PROBLEM", line)
    sys.exit(1 if failed or problems else 0)
