# CSP Bypass Lab

A local, self-contained lab with **13 hands-on CSP challenges**. Each challenge shows the exact CSP it enforces, a vulnerable mini-app, and a **Show Inst** panel with the full exploit walkthrough, explanation, and a **Run this payload** button. Every challenge also stores a leetspeak flag in `document.cookie`, and a **Capture the flag** card verifies your answer.

## Run it

```bash
cd csp-lab
python3 lab.py
```

Open **http://localhost:8000** in your browser (Chrome/Firefox).

- App origin: `http://localhost:8000`
- Fake allowlisted CDN origin: `http://localhost:8001`
- No dependencies, no pip install, no build step. Python 3 standard library only.

Press `Ctrl+C` to stop the servers. Progress is in-memory; restarting (or visiting `/api/reset`) resets all challenges. If ports 8000/8001 are busy, change `MAIN_PORT` / `CDN_PORT` at the top of `lab.py`.

> ⚠️ This lab is intentionally vulnerable (reflected XSS, `eval()`, JSONP, an open redirect, etc.). It is a teaching lab: never copy these patterns into real apps, and only deploy it where you intend it to be reachable.

## Deploy to Cloudflare (Git integration)

The Cloudflare deployment uses **two Workers from this same repo**: the app origin and the fake CDN origin. They must be separate origins so the "allowlisted third-party CDN" challenges keep their meaning.

### Current Cloudflare Workers Builds dashboard (Build command + Deploy command)

**Worker 1 — app**

| Setting | Value |
|---|---|
| Worker name | `csp-bypass-lab` |
| Root directory | `/` |
| **Build command** | `node scripts/build-app.mjs` |
| **Deploy command** | `npx wrangler deploy` |
| Build variables | none |

**Worker 2 — fake CDN**

| Setting | Value |
|---|---|
| Worker name | `csp-bypass-lab-cdn` |
| Root directory | `/` |
| **Build command** | `node scripts/build-cdn.mjs` |
| **Deploy command** | `npx wrangler deploy` |
| Build variables | none |

Each build script writes the selected Worker config to the git-ignored root `wrangler.toml` before `npx wrangler deploy` runs: `build-app.mjs` selects `wrangler.app.toml`, and `build-cdn.mjs` selects `wrangler.cdn.toml`. Both use `ASSETS` static assets from `dist/app` / `dist/cdn`. Leave the Deploy command as the default `npx wrangler deploy` for both Workers.

After both deploy, open **https://csp-bypass-lab.&lt;your-subdomain&gt;.workers.dev**. The app Worker automatically uses `https://csp-bypass-lab-cdn.&lt;your-subdomain&gt;.workers.dev` as the fake CDN origin.

If you use different Worker names, set runtime variables (in the Worker's Variables & Secrets settings) and redeploy:

- App Worker: `CDN_ORIGIN = https://<your-cdn-worker>.workers.dev`
- CDN Worker: `APP_ORIGIN = https://<your-app-worker>.workers.dev`

### Classic Cloudflare Pages projects (alternative)

If you create Pages projects instead of Workers, use **two Pages projects from the same repo**:

| Project | Build command | Build output directory |
|---|---|---|
| `csp-bypass-lab` (app) | `node scripts/build-app.mjs` | `dist/app` |
| `csp-bypass-lab-cdn` (fake CDN) | `node scripts/build-cdn.mjs` | `dist/cdn` |

Use Framework preset `None` and leave Root directory blank. After both deploy, open **https://csp-bypass-lab.pages.dev**.

Deployment notes:

- The app Worker serves all dynamic routes (`/ch/01/` … `/ch/13/`, `/api/*`, `/trusted/go`, `/leaks`) and static lab assets. The CDN Worker serves `/jsonp`, `/angular.min.js`, `/evil.js`, `/assets/app.js`, and `/leak`.
- Challenge 13's `/leak` request hits the CDN origin, which redirects it to the app origin's `/api/leak` so the leak log and solved state stay together.
- Solved/leak state is kept by the app Worker (in-memory + Cloudflare Cache API). Use `/api/reset` to clear it.
- The local `lab.py` server is unchanged and still works offline.

## How to use it

1. Open a challenge from the dashboard.
2. Read the policy shown at the top (this is the real policy enforced on that page).
3. Open **Show Inst**, read the explanation, then either click **Run this payload** or paste the payload into the target app's form yourself.
4. Payloads call `win()` — a lab helper that beacons the server and pops an alert. The challenge flips to **SOLVED ✅** automatically (real-world equivalent: `alert(document.domain)`, cookie theft, etc.).
5. Keep DevTools Console open while testing: blocked loads print the exact CSP directive that blocked them.
6. Each challenge page sets `flag=401EG{...}` in `document.cookie` (scoped to `/ch/NN/` so flags do not collide). Run `document.cookie` in the Console, paste the flag into **Capture the flag**, and submit — a correct flag is verified by `/api/check` and marks the challenge solved.
7. Challenge 13 is solved when your CSS leaks the full 4-digit PIN to the CDN — watch the **Leak log** at `/leaks`.

The dashboard also contains a condensed **“Read a CSP in 60 seconds”** workflow, a directive cheat sheet, and common traps.

## Flags & humor

Each challenge sets its own cookie on the challenge response:

```http
Set-Cookie: flag=401EG{...}; Path=/ch/NN/; SameSite=Lax
```

It is intentionally readable from JavaScript (`document.cookie`) — the flag is a CTF-style capture, not a server secret. Enter it in the **Capture the flag** form; `/api/check?c=NN&flag=...` returns `{"correct": true|false}` and marks the challenge solved when correct. Flags use the format `401EG{...}` with a leetspeak joke about that challenge:

| # | Challenge | Flag |
|---|---|---|
| 01 | Report-Only is not enforced | `401EG{r3p0r7_0nly_15_ju57_4_rum0r}` |
| 02 | unsafe-inline | `401EG{1nl1n3_15_f1n3_wh47_c0uld_g0_wr0ng}` |
| 03 | Meta CSP applied too late | `401EG{m37a_c5p_4lw4y5_4rr1v35_l47e}` |
| 04 | unsafe-eval | `401EG{3v4l_15_ju57_c0d3_w17h_7ru57_155u35}` |
| 05 | data: URI scripts | `401EG{d474_ur1_1_h4rdly_kn3w_ur1}` |
| 06 | JSONP on an allowlisted CDN | `401EG{7ru57_7h3_cdn_17_w1ll_c4ll_y0u_b4ck}` |
| 07 | AngularJS CSTI from the allowlisted CDN | `401EG{4ngul4r_1_6_9_5_15_4_54ndb0x_w17h0u7_7h3_54nd}` |
| 08 | Path allowlist + open redirect | `401EG{p47h5_4r3_5ugg3571v3_4f73r_4_r3d1r3c7}` |
| 09 | 'self' + same-origin JSONP | `401EG{5elf_15_j50np_w17h_b3n3f175}` |
| 10 | base-uri missing: hijack a nonce'd relative script | `401EG{7h3_n0nc3_15_v4l1d_7h3_l0c4710n_15_n07}` |
| 11 | Hardcoded / reused nonce | `401EG{4_n0nc3_7h47_n3v3r_ch4ng35_15_ju57_4_p455w0rd}` |
| 12 | strict-dynamic gadget | `401EG{7ru57_m3_7ru57_y0u_7ru57_7h3_g4dg37}` |
| 13 | Blind CSS exfiltration | `401EG{y0ur_p1n_15_5p34k1ng_1n_53l3c70r5}` |

## Challenges

| # | Title | Lesson |
|---|---|---|
| 01 | Report-Only is not enforced | `Content-Security-Policy-Report-Only` only reports; it never blocks |
| 02 | unsafe-inline | `'unsafe-inline'` without a nonce/hash/strict-dynamic allows inline XSS |
| 03 | Meta CSP applied too late | A `<meta>` CSP only covers content parsed after it; inject before the tag |
| 04 | unsafe-eval | `'unsafe-eval'` makes `eval()`/`Function()`/string timers a JS execution primitive |
| 05 | data: URI scripts | `data:` in `script-src` lets a `<script>` load attacker code from a data URL |
| 06 | JSONP on an allowlisted CDN | Allowlisted third-party hosts can serve JSONP with attacker-controlled callbacks |
| 07 | AngularJS CSTI from the allowlisted CDN | Allowlisting a CDN that hosts AngularJS 1.6.9 enables CSTI (`{{constructor.constructor(...)()}}`) |
| 08 | Path allowlist + open redirect | CSP ignores path matching after HTTP redirects; chain an open redirect under the allowed path to same-origin JSONP |
| 09 | 'self' + same-origin JSONP | `'self'` trusts the whole origin, including JSONP/API endpoints |
| 10 | base-uri missing: hijack a nonce'd relative script | Inject `<base>` before a relative nonce'd script; the hijacked URL still carries the valid nonce |
| 11 | Hardcoded / reused nonce | A nonce reused across responses is a public constant; attach it to an inline script |
| 12 | strict-dynamic gadget | Under `'strict-dynamic'`, find a trusted script that creates scripts from attacker input (`?widget=`) |
| 13 | Blind CSS exfiltration | `style-src 'unsafe-inline'` + HTML injection → CSS attribute selectors leak secrets via conditional image requests |

## Files

```
csp-lab/
├── lab.py                  # two local servers + all challenge definitions (stdlib only)
├── angular.min.js          # vendored AngularJS v1.6.9 (MIT) served by the fake CDN
├── static/
│   ├── lab.css             # lab UI styling
│   └── lab.js              # win() helper, flag form/checker, status polling, dashboard badges
├── cloudflare/
│   ├── app-worker.mjs      # Worker source for the app origin
│   └── cdn-worker.mjs      # Worker source for the fake CDN origin
├── scripts/
│   ├── build-app.mjs       # copies app static assets to dist/app
│   └── build-cdn.mjs       # copies CDN static assets to dist/cdn
├── wrangler.app.toml       # Cloudflare Workers config for the app
├── wrangler.cdn.toml       # Cloudflare Workers config for the fake CDN
└── README.md
```

`dist/`, `.wrangler/`, and the generated root `wrangler.toml` are git-ignored.

## Useful endpoints (lab internals)

- `/leaks` — fake CDN request log used by Challenge 13
- `/api/status` — JSON of solved challenges
- `/api/check?c=NN&flag=...` — verify a challenge flag (`{"correct": true|false}`); correct answers mark the challenge solved
- `/api/reset` — clear progress and leak log
- `http://localhost:8001/` — fake CDN index (lists hosted endpoints: `/jsonp`, `/angular.min.js`, `/evil.js`, `/assets/app.js`, `/leak`)
