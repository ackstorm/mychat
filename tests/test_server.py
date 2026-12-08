"""server.py: the workspace steps and the signed cookies, against a fake Coder API.

Run: uv run --with pytest pytest -q
"""

import importlib.util
import os
from pathlib import Path

import pytest

SERVER = Path(__file__).parents[1] / "server.py"

os.environ.update({
    "CODER_URL": "http://coder", "CODER_HOST": "coder.example.com", "CODER_KEY": "a" * 10 + "b" * 22,
    "OIDC_ISSUER": "https://auth.example.com", "OIDC_CLIENT_ID": "chat", "OIDC_CLIENT_SECRET": "s",
    "PUBLIC_URL": "https://mychat.example.com", "EMAIL_DOMAIN": "example.com",
    "CHAT_TEMPLATE": "pod", "CHAT_APP": "openchamber", "CHAT_PARAM": "default_workspace",
    "CHAT_THEME": "red",
})
spec = importlib.util.spec_from_file_location("chat_router", SERVER)
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)

USER = {"id": "u1", "username": "janedoe", "status": "active"}
TEMPLATE = {"id": "t1", "organization_id": "o1"}


def workspace(status, transition="start", lifecycle="ready", agent_status="connected", health="healthy",
              name="chat", built="2026-11-11T10:00:00Z"):
    agent = {"name": "main", "status": agent_status, "lifecycle_state": lifecycle,
             "apps": [{"slug": "openchamber", "health": health,
                       # Coder drops the agent name for apps with a slug.
                       "subdomain_name": f"openchamber--{name}--janedoe"}]}
    return {"id": "w1", "name": name, "dormant_at": None,
            "latest_build": {"status": status, "transition": transition, "created_at": built,
                             "resources": [{"agents": [agent]}]}}


class FakeCoder:
    def __init__(self, users=(), workspaces=(), unmarked=(), fail=None):
        self.users, self.fail, self.calls = list(users), fail or {}, []
        self.workspaces, self.unmarked = list(workspaces), list(unmarked)

    def __call__(self, method, path, body=None):
        self.calls.append((method, path.split("?")[0], body))
        key = (method, path.split("?")[0])
        if key in self.fail:
            raise srv.CoderError(self.fail.pop(key), "")
        if key == ("GET", "/api/v2/users"):
            return {"users": self.users}
        if key == ("GET", "/api/v2/workspaces"):
            marked = "param%3Adefault_workspace%3Dtrue" in path
            return {"workspaces": self.workspaces if marked else self.workspaces + self.unmarked}
        if key == ("GET", "/api/v2/templates"):
            return [TEMPLATE]
        return {}

    def posted(self):
        return [(path, body) for method, path, body in self.calls if method == "POST"]


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = FakeCoder(**kw)
        monkeypatch.setattr(srv, "coder", f)
        return f
    return install


def test_new_user_is_created_as_oidc_by_email(fake):
    f = fake()
    assert srv.step("jane.doe@example.com", "Jane")["stage"] == "account"
    assert f.posted() == [("/api/v2/users", {
        "email": "jane.doe@example.com", "username": "janedoe", "name": "Jane",
        "login_type": "oidc", "user_status": "active", "organization_ids": ["o1"]})]


def test_without_a_chat_workspace_one_is_created_marked(fake):
    f = fake(users=[USER])
    assert srv.step("jane.doe@example.com", "Jane")["stage"] == "create"
    assert f.posted() == [("/api/v2/users/u1/workspaces", {
        "template_id": "t1", "name": "pod", "rich_parameter_values": [{"name": "default_workspace", "value": "true"}]})]


def test_unmarked_workspaces_from_the_template_get_a_warning_not_a_new_one(fake):
    f = fake(users=[USER], unmarked=[workspace("stopped", "stop")])
    result = srv.step("jane.doe@example.com", "Jane")
    assert result["stage"] == "error" and result["text"].startswith("No default instance found")
    assert f.posted() == []


def test_name_taken_outside_the_template_is_an_error(fake):
    fake(users=[USER], fail={("POST", "/api/v2/users/u1/workspaces"): 409})
    with pytest.raises(srv.CoderError):
        srv.step("jane.doe@example.com", "Jane")


def test_running_then_oldest_build_wins(fake):
    fake(users=[USER], workspaces=[
        workspace("stopped", "stop", name="old-stopped", built="2026-11-01T00:00:00Z"),
        workspace("running", name="new-running", built="2026-11-11T12:00:00Z"),
        workspace("running", name="old-running", built="2026-11-10T12:00:00Z"),
    ])
    assert "--old-running--" in srv.step("jane.doe@example.com", "Jane")["url"]


def test_stopped_workspace_is_started(fake):
    f = fake(users=[USER], workspaces=[workspace("stopped", "stop")])
    assert srv.step("jane.doe@example.com", "Jane")["stage"] == "start"
    assert f.posted() == [("/api/v2/workspaces/w1/builds", {"transition": "start"})]


@pytest.mark.parametrize("ws,stage", [
    (workspace("starting"), "start"),
    (workspace("running", agent_status="connecting", lifecycle="starting"), "agent"),
    (workspace("running", health="initializing"), "app"),
    (workspace("running", lifecycle="start_error"), "error"),
    (workspace("failed"), "error"),
])
def test_waits_and_failures_post_nothing(fake, ws, stage):
    f = fake(users=[USER], workspaces=[ws])
    assert srv.step("jane.doe@example.com", "Jane")["stage"] == stage
    assert f.posted() == []


def test_ready_workspace_returns_the_app_subdomain(fake):
    fake(users=[USER], workspaces=[workspace("running")])
    assert srv.step("jane.doe@example.com", "Jane") == {
        "stage": "ready", "url": "https://openchamber--chat--janedoe.coder.example.com/"}


def test_suspended_user_is_refused(fake):
    fake(users=[{**USER, "status": "suspended"}])
    assert srv.step("jane.doe@example.com", "Jane")["stage"] == "error"


@pytest.mark.parametrize("url,expected", [
    ("https://openchamber--main--ec2--janedoe.coder.example.com/a?b=1#c",
     ("ec2", "https://openchamber--main--ec2--janedoe.coder.example.com/a?b=1#c")),
    ("https://openchamber--ec2--janedoe.coder.example.com", ("ec2", "https://openchamber--ec2--janedoe.coder.example.com/")),
    ("https://openchamber--main--ec2--someone.coder.example.com/", None),
    ("https://code-server--main--ec2--janedoe.coder.example.com/", None),
    ("http://openchamber--main--ec2--janedoe.coder.example.com/", None),
    ("https://openchamber--main--ec2--janedoe.coder.example.com.evil.com/", None),
    ("https://evil.com/?x=openchamber--main--ec2--janedoe.coder.example.com", None),
    ("", None),
])
def test_resume_target_only_accepts_the_users_own_chat_app(url, expected):
    assert srv.resume_target(url, "janedoe") == expected


NEXT = "https://openchamber--main--ec2--janedoe.coder.example.com/s/1"


def test_next_starts_the_named_workspace_even_if_not_default(fake):
    named = {**workspace("stopped", "stop", name="ec2"), "id": "w2"}
    f = fake(users=[USER], workspaces=[workspace("running")], unmarked=[named])
    assert srv.step("jane.doe@example.com", "Jane", NEXT)["stage"] == "start"
    assert f.posted() == [("/api/v2/workspaces/w2/builds", {"transition": "start"})]


def test_next_returns_to_the_same_url_when_ready(fake):
    fake(users=[USER], unmarked=[workspace("running", name="ec2")])
    assert srv.step("jane.doe@example.com", "Jane", NEXT) == {"stage": "ready", "url": NEXT}


def test_next_to_a_missing_workspace_creates_nothing(fake):
    f = fake(users=[USER])
    assert srv.step("jane.doe@example.com", "Jane", NEXT)["stage"] == "error"
    assert f.posted() == []


def test_next_of_another_user_falls_back_to_the_default_workspace(fake):
    fake(users=[USER], workspaces=[workspace("running")])
    other = NEXT.replace("janedoe", "someone")
    assert srv.step("jane.doe@example.com", "Jane", other)["url"] == \
        "https://openchamber--chat--janedoe.coder.example.com/"


def test_token_is_the_key_split_as_coder_expects():
    assert srv.CODER_TOKEN == "a" * 10 + "-" + "b" * 22


def test_cookies_reject_tampering_and_expiry():
    value = srv.seal({"e": "a@example.com"}, 60)
    assert srv.unseal(value)["e"] == "a@example.com"
    _, sig = value.split(".")
    assert srv.unseal(srv.b64(b'{"e":"b@example.com","x":9999999999}') + "." + sig) is None
    assert srv.unseal(srv.seal({"e": "a@example.com"}, -1)) is None
    assert srv.unseal("") is None


def test_render_uses_the_theme_and_escapes_user_text():
    page = srv.render("Welcome, <b>@SUB@", "sub", "STARTING", "jane@example.com", progress=True).decode()
    assert '<html lang="en" class="red">' in page
    assert "<h1>Welcome, &lt;b&gt;@SUB@</h1>" in page
    assert 'id="term"' in page and "poll();" in page and 'id="mid" hidden' in page


def test_render_error_page_has_no_poll():
    page = srv.render("Sign-in failed", "x", "FAILED", "Single sign-on", ("Try again", "/"), error=True).decode()
    assert '<body class="tone-err">' in page and "poll();" not in page
    assert '<div class="mid" id="mid"><div class="problem" role="alert"></div><a class="btn" href="/">Try again</a>' in page
