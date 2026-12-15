# CSP Bypass Lab

A local, self-contained lab with **13 hands-on CSP challenges**. Each challenge shows the exact CSP it enforces, a vulnerable mini-app, and a **Show Inst** panel with the walkthrough and exploit payload. **Show Inst starts locked** so you have to build the exploit yourself: capture the flag with the challenge payload, submit it, and the full walkthrough unlocks. Flags are not present in the page source or in `document.cookie` on initial load — they are released server-side only after the exploit runs.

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
| **Custom domain** | `cdn.csp.egyptorigin.com` |

Each build script writes the selected Worker config to the git-ignored root `wrangler.toml` before `npx wrangler deploy` runs: `build-app.mjs` selects `wrangler.app.toml`, and `build-cdn.mjs` selects `wrangler.cdn.toml`. Both use `ASSETS` static assets from `dist/app` / `dist/cdn`. Leave the Deploy command as the default `npx wrangler deploy` for both Workers.

`wrangler.cdn.toml` attaches the fake CDN Worker to the custom domain **https://cdn.csp.egyptorigin.com** (via the `routes` entry with `custom_domain = true`). Make sure the `egyptorigin.com` zone is active in the same Cloudflare account so Workers can provision the DNS record and certificate. The app Worker automatically uses `https://cdn.csp.egyptorigin.com` as the fake CDN origin in production; local `wrangler dev` continues to use `http://localhost:8789`.

After both deploy, open the app Worker URL (for example **https://csp-bypass-lab.&lt;your-subdomain&gt;.workers.dev**) — its allowlists point at `https://cdn.csp.egyptorigin.com`.

If you use a different CDN hostname, set runtime variables (in the Worker's Variables & Secrets settings) and redeploy:

- App Worker: `CDN_ORIGIN = https://<your-cdn-host>`
- CDN Worker: `APP_ORIGIN = https://<your-app-host>` (optional; `/leak` normally derives the app origin from the challenge page's `Referer` header)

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
3. **Show Inst** gives the vulnerability explanation and a hint while locked. Write the exploit payload yourself and submit it to the target app's form.
4. When the exploit runs JavaScript on the challenge page, call `POST /api/claim` with JSON `{"c":"NN"}` (for the JS challenges). The claim endpoint validates that the request came from that challenge page, returns the flag, and sets `flag=401EG{...}` in `document.cookie`.
5. JSONP challenges (`06`, `08`, `09`) return the flag to the JSONP callback that runs in the challenge page, and set `document.cookie`. Challenge `13` sets the flag cookie when the full 4-digit PIN reaches the leak log.
6. Paste the flag into **Capture the flag** and submit it. `/api/check` verifies it and marks the challenge **SOLVED ✅**.
7. Reload the challenge to unlock the full **Show Inst** explanation and reference payload. Keep DevTools Console open while testing: blocked loads print the exact CSP directive that blocked them.

The dashboard also contains a condensed **“Read a CSP in 60 seconds”** workflow, a directive cheat sheet, and common traps.

## Flags

Flags use the `401EG{...}` format with a leetspeak joke for each challenge, scoped per challenge via `Path=/ch/NN/`. **The flag values are intentionally not listed here.**

- Initial challenge pages do **not** set or expose a `flag` cookie.
- JS challenges release the flag through `POST /api/claim` (JSON `{"c":"NN"}`, only accepted from the matching `/ch/NN/` page) and set `flag=401EG{...}; Path=/ch/NN/; SameSite=Lax`.
- JSONP challenges include the flag in the callback response only when requested from their challenge page.
- Challenge 13 sets the flag cookie when `/leak?d=4821` reaches the app's `/api/leak` endpoint.
- The **Capture the flag** form submits to `/api/check?c=NN&flag=...`, which returns `{"correct": true|false}` and marks the challenge solved on a correct answer.

> If this repository is public, note that the flag values still exist in the server source (`lab.py`, `cloudflare/app-worker.mjs`, `cloudflare/cdn-worker.mjs`). Use a private repo or move the flags into server-side environment/secrets if players must not be able to read them from GitHub.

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
│   └── lab.js              # flag form/checker, status polling, dashboard badges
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
- `/api/claim` — `POST` JSON `{"c":"NN"}` from `/ch/NN/`; returns the hidden flag and sets the challenge cookie
- `/api/check?c=NN&flag=...` — verify a challenge flag (`{"correct": true|false}`); correct answers mark the challenge solved
- `/api/reset` — clear progress and leak log
- `http://localhost:8001/` — fake CDN index (in production: `https://cdn.csp.egyptorigin.com`) listing hosted endpoints: `/jsonp`, `/angular.min.js`, `/evil.js`, `/assets/app.js`, `/leak`
