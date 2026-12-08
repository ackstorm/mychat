"""chat-router: sends each user to the remote app (CHAT_APP) of their chat workspace in Coder.

GET /          Dex login, then a page that brings the workspace up and redirects
GET /?next=    the same for the workspace of a CHAT_APP URL, then back to that URL
GET /callback  Dex OIDC callback
GET /status    one step towards a ready workspace -> {"stage", "text"} or {"url"}
GET /healthz   200 while the Coder token works (readiness)
GET /livez     200 (liveness)

The chat workspace is the user's workspace whose template parameter CHAT_PARAM is true:
a running one first, then the one whose latest build is oldest. The router creates the
Coder user (login_type oidc: Coder links it by email on their first Coder login) when
missing, and a workspace from CHAT_TEMPLATE, named after it, only when the user has none
from that template; unmarked ones get an error instead.

next is the CHAT_APP URL the gateway sends here when Coder answers that its workspace
is offline (apps/coder/post/chat-app-resume.yaml). Only a URL of the logged-in user's
own workspace is followed: that workspace is started, never created, whether default or not.

This file is shipped in a ConfigMap that Flux substitutes: it must never contain a dollar
sign followed by an opening brace.
"""

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

E = os.environ
CODER_URL = E["CODER_URL"]
CODER_HOST = E["CODER_HOST"]
# Coder API key "<id>-<secret>" from the generated 32-character key (service-account-job.yaml).
CODER_TOKEN = E["CODER_KEY"][:10] + "-" + E["CODER_KEY"][10:]
ISSUER = E["OIDC_ISSUER"]
CLIENT_ID = E["OIDC_CLIENT_ID"]
CLIENT_SECRET = E["OIDC_CLIENT_SECRET"]
PUBLIC_URL = E["PUBLIC_URL"]
EMAIL_DOMAIN = E["EMAIL_DOMAIN"].lower()
TEMPLATE = E["CHAT_TEMPLATE"]
APP = E["CHAT_APP"]
PARAM = E["CHAT_PARAM"]
THEME = E["CHAT_THEME"]

KEY = hashlib.sha256(b"chat-router:" + CLIENT_SECRET.encode()).digest()
SESSION_TTL = 12 * 3600
LOGIN_TTL = 600


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# --- signed cookies ---------------------------------------------------------------

def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def seal(data, ttl):
    payload = b64(json.dumps({**data, "x": int(time.time()) + ttl}).encode())
    return payload + "." + b64(hmac.new(KEY, payload.encode(), "sha256").digest())


def unseal(value):
    payload, _, sig = (value or "").partition(".")
    if not hmac.compare_digest(sig, b64(hmac.new(KEY, payload.encode(), "sha256").digest())):
        return None
    data = json.loads(unb64(payload))
    return data if data["x"] > time.time() else None


# --- Coder API --------------------------------------------------------------------

class CoderError(Exception):
    def __init__(self, status, body):
        super().__init__(f"coder {status}: {body}")
        self.status = status


def coder(method, path, body=None):
    req = urllib.request.Request(
        CODER_URL + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Coder-Session-Token": CODER_TOKEN, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise CoderError(e.code, e.read(500).decode(errors="replace")) from None


def q(query):
    return urllib.parse.quote(query)


def username_from(email):
    # Coder's own rule (codersdk.UsernameFrom): the local part without invalid characters.
    return re.sub(r"[^a-z0-9-]", "", email.split("@")[0].lower())[:32].strip("-")


def template():
    found = coder("GET", "/api/v2/templates?q=" + q(f"exact_name:{TEMPLATE}"))
    if not found:
        raise CoderError(404, f"template {TEMPLATE} not found")
    return found[0]


def user_by_email(email):
    users = coder("GET", "/api/v2/users?q=" + q(f"email:{email}"))["users"]
    return users[0] if users else None


def workspaces(username, search):
    return coder("GET", "/api/v2/workspaces?q=" + q(f"owner:{username} {search}"))["workspaces"]


def resume_target(next_url, username):
    """(workspace name, URL) when next_url is APP on one of username's workspaces, else None.
    Coder app hosts: <app>--<agent>--<workspace>--<user> or <app>--<workspace>--<user>."""
    url = urllib.parse.urlsplit(next_url or "")
    host, suffix = url.hostname or "", "." + CODER_HOST
    parts = host[:-len(suffix)].split("--") if host.endswith(suffix) else []
    if url.scheme != "https" or len(parts) not in (3, 4) or parts[0] != APP or parts[-1] != username.lower():
        return None
    return parts[-2], urllib.parse.urlunsplit(("https", host, url.path or "/", url.query, url.fragment))


def stage(name, text):
    return {"stage": name, "text": text}


def failed(text):
    return {"stage": "error", "text": text}


def step(email, name, next_url=None):
    """Moves the user's chat workspace, or the one next_url names, one step towards ready;
    idempotent, any tab may poll."""
    user = user_by_email(email)
    if user is None:
        try:
            coder("POST", "/api/v2/users", {
                "email": email,
                "username": username_from(email),
                "name": name,
                "login_type": "oidc",
                "user_status": "active",
                "organization_ids": [template()["organization_id"]],
            })
            log(f"created coder user {email}")
        except CoderError as e:
            # 409: another tab created it, or the username belongs to someone else.
            if e.status != 409 or user_by_email(email) is None:
                raise
        return stage("account", "Creating your account")
    if user["status"] == "suspended":
        return failed("Your Coder account is suspended.")

    target = resume_target(next_url, user["username"])
    if target:
        found = [w for w in workspaces(user["username"], f"name:{target[0]}") if w["name"].lower() == target[0]]
        if not found:
            return failed(f"Workspace {target[0]} not found.")
    else:
        found = workspaces(user["username"], f"param:{PARAM}=true")
    if not found:
        if workspaces(user["username"], f"template:{TEMPLATE}"):
            return failed(f"No default instance found: mark one of your {TEMPLATE} workspaces "
                          f"as default ({PARAM}) in Coder.")
        try:
            coder("POST", f"/api/v2/users/{user['id']}/workspaces", {
                "template_id": template()["id"],
                "name": TEMPLATE,
                "rich_parameter_values": [{"name": PARAM, "value": "true"}],
            })
            log(f"created workspace {user['username']}/{TEMPLATE}")
            return stage("create", "Creating your workspace")
        except CoderError as e:
            # 409: another tab created it a moment ago; the next poll finds it.
            if e.status != 409 or not workspaces(user["username"], f"template:{TEMPLATE}"):
                raise
            return stage("create", "Creating your workspace")

    ws = min(found, key=lambda w: (w["latest_build"]["status"] != "running", w["latest_build"]["created_at"]))
    build = ws["latest_build"]
    status = build["status"]
    if ws.get("dormant_at"):
        return failed("Your workspace is dormant: open Coder to reactivate it.")
    if status in ("stopped", "canceled") or (status == "failed" and build["transition"] == "stop"):
        coder("POST", f"/api/v2/workspaces/{ws['id']}/builds", {"transition": "start"})
        log(f"started workspace {user['username']}/{ws['name']}")
        return stage("start", "Starting your workspace")
    if status in ("pending", "starting"):
        return stage("start", "Starting your workspace")
    if status in ("stopping", "canceling"):
        return stage("start", "Waiting for the workspace to stop before starting it")
    if status != "running":
        return failed(f"Your workspace is {status}.")

    for agent in (a for r in build["resources"] for a in r.get("agents") or []):
        app = next((p for p in agent.get("apps") or [] if p["slug"] == APP), None)
        if app is None:
            continue
        if agent["lifecycle_state"] in ("start_error", "start_timeout", "shutdown_error"):
            return failed(f"The workspace started with errors ({agent['lifecycle_state']}).")
        if agent["status"] != "connected" or agent["lifecycle_state"] != "ready":
            return stage("agent", "Waiting for the workspace to boot")
        if app["health"] not in ("healthy", "disabled"):
            return stage("app", "Waiting for the remote app")
        if target:
            return {"stage": "ready", "url": target[1]}
        # Coder's own host for the app: it drops the agent name when it can.
        return {"stage": "ready", "url": f"https://{app['subdomain_name']}.{CODER_HOST}/"}
    return failed(f"The workspace has no {APP} app.")


# --- Dex OIDC ---------------------------------------------------------------------

_discovery = None


def discovery():
    global _discovery
    if _discovery is None:
        with urllib.request.urlopen(ISSUER + "/.well-known/openid-configuration", timeout=10) as r:
            _discovery = json.load(r)
    return _discovery


def login_redirect(next_url=None):
    state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    url = discovery()["authorization_endpoint"] + "?" + urllib.parse.urlencode({
        "client_id": CLIENT_ID,
        "redirect_uri": PUBLIC_URL + "/callback",
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return url, seal({"s": state, "v": verifier, "n": next_url}, LOGIN_TTL)


def exchange(code, verifier):
    """Returns the id_token claims. Taken straight from Dex's token endpoint over TLS, so
    the signature need not be checked (OIDC Core 3.1.3.7)."""
    req = urllib.request.Request(
        discovery()["token_endpoint"],
        data=urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": PUBLIC_URL + "/callback",
            "code_verifier": verifier,
        }).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(
            f"{urllib.parse.quote(CLIENT_ID)}:{urllib.parse.quote(CLIENT_SECRET)}".encode()).decode()},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        id_token = json.load(r)["id_token"]
    claims = json.loads(unb64(id_token.split(".")[1]))
    aud = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if claims["iss"] != ISSUER or CLIENT_ID not in aud:
        raise ValueError("id_token issuer or audience mismatch")
    return claims


# --- HTTP -------------------------------------------------------------------------

SHIELD = ('<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 4 6v6c0 4.5 3.4 7.3 8 10 4.6-2.7 8-5.5 '
          '8-10V6z"/><path d="m9 12 2 2 4-4"/></svg>')

# The card and the four themes of ACH's sign-in pages (ach: internal/platformapi/auth/page.html).
PAGE = """<!doctype html>
<html lang="en" class="@THEME@"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chat</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--background:oklch(0.14 0.005 260);--surface:oklch(0.18 0.008 260);--surface-inset:oklch(0.12 0.005 260);--card:oklch(0.18 0.008 260);--border:oklch(0.28 0.01 260);--text-primary:oklch(0.93 0.005 260);--text-secondary:oklch(0.65 0.01 260);--text-tertiary:oklch(0.45 0.01 260);--primary:oklch(0.72 0.19 150);--primary-foreground:oklch(0.18 0.04 150);--destructive:oklch(0.6 0.2 25);--glow-1:oklch(0.72 0.19 150 / 0.12);--glow-2:oklch(0.65 0.18 210 / 0.07);--glow-3:oklch(0.72 0.19 150 / 0.05)}
:root.light{--background:oklch(0.985 0.004 260);--surface:oklch(1 0 0);--surface-inset:oklch(0.96 0.004 260);--card:oklch(1 0 0);--border:oklch(0.9 0.008 260);--text-primary:oklch(0.22 0.015 260);--text-secondary:oklch(0.44 0.012 260);--text-tertiary:oklch(0.58 0.01 260);--primary:oklch(0.68 0.19 150);--primary-foreground:oklch(1 0 0);--destructive:oklch(0.55 0.22 25);--glow-1:oklch(0.68 0.19 150 / 0.12);--glow-2:oklch(0.7 0.16 210 / 0.1);--glow-3:oklch(0.82 0.12 150 / 0.12)}
:root.pastel{--background:oklch(0.975 0.022 330);--surface:oklch(0.99 0.012 320);--surface-inset:oklch(0.975 0.018 320);--card:oklch(0.992 0.01 320);--border:oklch(0.9 0.032 320);--text-primary:oklch(0.31 0.08 305);--text-secondary:oklch(0.5 0.06 305);--text-tertiary:oklch(0.62 0.05 312);--primary:oklch(0.71 0.17 322);--primary-foreground:oklch(0.97 0.012 320);--destructive:oklch(0.62 0.2 18);--glow-1:oklch(0.8 0.15 300 / 0.62);--glow-2:oklch(0.84 0.12 220 / 0.62);--glow-3:oklch(0.84 0.13 350 / 0.62)}
:root.red{--background:oklch(0.985 0.004 277);--surface:oklch(1 0 0);--surface-inset:oklch(0.965 0.006 277);--card:oklch(1 0 0);--border:oklch(0.863 0.019 279);--text-primary:oklch(0.241 0.092 259);--text-secondary:oklch(0.5 0.042 268);--text-tertiary:oklch(0.62 0.03 281);--primary:oklch(0.682 0.207 20);--primary-foreground:oklch(1 0 0);--destructive:oklch(0.564 0.223 28);--glow-1:oklch(0.78 0.13 22 / 0.55);--glow-2:oklch(0.72 0.11 245 / 0.4);--glow-3:oklch(0.8 0.12 20 / 0.5)}
:root{--sans:system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace}
.tone-err{--primary:var(--destructive)}
body{font-family:var(--sans);color:var(--text-primary);min-height:100vh;display:flex;flex-direction:column;background-color:var(--background);background-image:radial-gradient(ellipse 70% 55% at 12% -5%,var(--glow-1),transparent),radial-gradient(ellipse 65% 55% at 88% 8%,var(--glow-2),transparent),radial-gradient(ellipse 80% 65% at 50% 105%,var(--glow-3),transparent)}
.brand{display:inline-flex;align-items:center;gap:8px;font-weight:600}
.brand svg{fill:none;stroke:var(--primary);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
header{height:56px;flex:none;display:flex;align-items:center;padding:0 24px;border-bottom:1px solid var(--border);background:var(--surface);font-size:14px}
header svg{width:18px;height:18px}
.stage{flex:1;display:flex;align-items:flex-start;justify-content:center;padding:12vh 24px 48px}
main{width:100%;max-width:480px;background:var(--card);border:1px solid var(--border);border-radius:12px;box-shadow:0 1px 2px rgb(0 0 0 / 0.05)}
.top{padding:32px 32px 24px;border-bottom:1px solid var(--border)}
.top .brand{font-size:24px;letter-spacing:-0.02em}
.top .brand svg{width:26px;height:26px}
h1{margin-top:16px;font-size:24px;font-weight:600;line-height:1.25;overflow-wrap:anywhere}
.sub{margin-top:16px;font-size:14px;line-height:1.6;color:var(--text-secondary);overflow-wrap:anywhere}
.term{margin-top:20px;font-family:var(--mono);font-size:12.5px;line-height:1.8;color:var(--text-secondary);background:var(--surface-inset);border:1px solid var(--border);border-radius:8px;padding:12px 14px;overflow-wrap:anywhere}
.term .ps,.term .done{color:var(--text-tertiary)}
.term .verb,.term .out{color:var(--primary)}
.term .now{color:var(--text-primary)}
.mid{padding:28px 32px;display:grid;gap:16px}
.mid[hidden]{display:none}
.problem{font-size:13px;line-height:1.5;color:var(--destructive);border:1px solid color-mix(in oklch,var(--destructive) 35%,transparent);background:color-mix(in oklch,var(--destructive) 8%,transparent);border-radius:6px;padding:10px 12px}
.problem:empty{display:none}
.btn{display:flex;align-items:center;justify-content:center;font:600 14px var(--sans);padding:10px 16px;border-radius:6px;text-decoration:none;background:var(--primary);color:var(--primary-foreground)}
.btn:hover{filter:brightness(1.08)}
.foot{display:flex;align-items:center;gap:16px;padding:20px 32px;border-top:1px solid var(--border);font-family:var(--mono);font-size:11px;color:var(--text-secondary)}
.lock{display:inline-flex;align-items:center;gap:8px;min-width:0;overflow-wrap:anywhere}
.lock svg{width:15px;height:15px;flex:none;fill:none;stroke:var(--text-secondary);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.status{margin-left:auto;flex:none;white-space:nowrap;display:inline-flex;align-items:center;gap:8px;color:var(--primary);font-weight:600;letter-spacing:0.1em}
.dot{width:8px;height:8px;border-radius:50%;background:var(--primary);box-shadow:0 0 8px var(--primary);animation:pulse 2s ease-in-out infinite}
@keyframes pulse{50%{opacity:.4}}
@media (max-width:520px){.top,.mid,.foot{padding-left:20px;padding-right:20px}}
</style></head><body class="@TONE@">
<header><span class="brand">@SHIELD@ACH &middot; Chat</span></header>
<div class="stage"><main>
<div class="top"><span class="brand">@SHIELD@Chat</span><h1>@TITLE@</h1><p class="sub" id="sub">@SUB@</p>@TERM@</div>
<div class="mid" id="mid"@HIDDEN@><div class="problem" role="alert"></div><a class="btn" href="@HREF@">@BUTTON@</a></div>
<div class="foot"><span class="lock"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>@WHO@</span><span class="status" role="status"><span class="dot" aria-hidden="true"></span><span id="label">@LABEL@</span></span></div>
</main></div>@SCRIPT@</body></html>
"""

TERM = '<div class="term" id="term"><span class="ps">$</span> <span class="verb">mychat</span> open</div>'

SCRIPT = """<script>
const term = document.getElementById("term"), label = document.getElementById("label"),
  sub = document.getElementById("sub"), started = Date.now();
let last = null;
function show(stage, text, cls, mark) {
  if (!last || last.dataset.stage !== stage) {
    if (last) { last.className = "done"; last.textContent = "✓ " + last.dataset.text; }
    term.appendChild(document.createElement("br"));
    last = term.appendChild(document.createElement("span"));
    last.dataset.stage = stage;
  }
  last.dataset.text = text;
  last.className = cls;
  last.textContent = mark + " " + text;
}
function fail(text) {
  show("error", "stopped", "out", "✗");
  document.body.className = "tone-err";
  label.textContent = "FAILED";
  sub.textContent = "Your chat workspace could not be brought up.";
  const mid = document.getElementById("mid");
  mid.firstElementChild.textContent = text;
  mid.hidden = false;
}
async function poll() {
  let r;
  try {
    const res = await fetch("/status" + location.search, {cache: "no-store"});
    if (res.status === 401) { location.reload(); return; }
    r = await res.json();
  } catch (e) {
    r = {stage: "retry", text: "Connection lost, retrying"};
  }
  if (r.url) {
    show("ready", "Ready, opening the remote app", "out", "✓");
    label.textContent = "READY";
    sub.textContent = "Your workspace is up. Opening the remote app.";
    location.replace(r.url);
    return;
  }
  if (r.stage === "error") { fail(r.text); return; }
  if (Date.now() - started > 300000) { fail("Your workspace is taking longer than 5 minutes."); return; }
  show(r.stage, r.text, "now", "…");
  setTimeout(poll, 2000);
}
poll();
</script>"""


def render(title, sub, label, who, button=None, error=False, progress=False):
    """One page of the router. button is (text, href); progress adds the steps a poll fills in."""
    text, href = button or ("", "")
    values = {
        "THEME": html.escape(THEME), "TONE": "tone-err" if error else "", "SHIELD": SHIELD,
        "TITLE": html.escape(title), "SUB": html.escape(sub), "LABEL": label, "WHO": html.escape(who),
        "TERM": TERM if progress else "", "SCRIPT": SCRIPT if progress else "",
        "HIDDEN": "" if button and not progress else " hidden",
        "BUTTON": html.escape(text), "HREF": html.escape(href),
    }
    # One pass: a user's name holding a placeholder is never substituted again.
    return re.sub(r"@([A-Z]+)@", lambda m: values[m[1]], PAGE).encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        next_url = dict(urllib.parse.parse_qsl(url.query)).get("next")
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        session = unseal(cookies["chat_session"].value) if "chat_session" in cookies else None
        try:
            if url.path == "/livez":
                return self.reply(200, "text/plain", b"ok")
            if url.path == "/healthz":
                coder("GET", "/api/v2/users/me")
                return self.reply(200, "text/plain", b"ok")
            if url.path == "/callback":
                return self.callback(url, cookies)
            if url.path == "/status":
                return self.status(session, next_url)
            if url.path == "/":
                if not session:
                    target, login = login_redirect(next_url)
                    return self.redirect(target, ("chat_login", login, LOGIN_TTL))
                return self.reply(200, "text/html; charset=utf-8", render(
                    "Welcome, " + session["n"],
                    "Bringing your chat workspace up. The remote app opens by itself when it is ready.",
                    "STARTING", session["e"], ("Open Coder", f"https://{CODER_HOST}/"), progress=True))
            return self.reply(404, "text/plain", b"not found")
        except CoderError as e:
            log(str(e))
            return self.fail(503, "Coder is unavailable", "mychat cannot reach Coder right now. Try again in a minute.")
        except (urllib.error.URLError, ValueError, KeyError) as e:
            log(f"{url.path}: {type(e).__name__}: {e}")
            return self.fail(502, "Sign-in failed", "The sign-in could not be completed.", ("Try again", "/"))

    def status(self, session, next_url):
        if not session:
            return self.reply(401, "application/json", b"null")
        try:
            body = step(session["e"], session["n"], next_url)
        except CoderError as e:
            log(f"{session['e']}: {e}")
            body = failed(f"Coder answered {e.status}.")
        except Exception as e:  # the page must always get JSON it can show
            log(f"{session['e']}: {type(e).__name__}: {e}")
            body = failed("Unexpected error: see the chat-router logs.")
        return self.reply(200, "application/json", json.dumps(body).encode())

    def callback(self, url, cookies):
        params = dict(urllib.parse.parse_qsl(url.query))
        login = unseal(cookies["chat_login"].value) if "chat_login" in cookies else None
        if not login or not hmac.compare_digest(params.get("state", ""), login["s"]) or "code" not in params:
            return self.redirect("/")
        claims = exchange(params["code"], login["v"])
        email = claims["email"].lower()
        if not email.endswith("@" + EMAIL_DOMAIN):
            return self.fail(403, "Not allowed", f"{email} is not in {EMAIL_DOMAIN}.")
        session = seal({"e": email, "n": claims.get("name") or email}, SESSION_TTL)
        home = "/?" + urllib.parse.urlencode({"next": login["n"]}) if login.get("n") else "/"
        return self.redirect(home, ("chat_session", session, SESSION_TTL), ("chat_login", "", 0))

    def redirect(self, location, *cookies):
        self.send_response(302)
        self.send_header("Location", location)
        for name, value, ttl in cookies:
            self.send_header("Set-Cookie", f"{name}={value}; Max-Age={ttl}; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def fail(self, status, title, sub, button=None):
        self.reply(status, "text/html; charset=utf-8", render(title, sub, "FAILED", "Single sign-on", button, error=True))

    def reply(self, status, ctype, body):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # no request lines: callback URLs carry codes
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8080), Handler).serve_forever()
