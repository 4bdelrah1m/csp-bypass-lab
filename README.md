# CSP Bypass Lab

A local, self-contained lab with **13 hands-on CSP challenges**. Each challenge shows the exact CSP it enforces, a vulnerable mini-app, and a **Show Inst** panel with the full exploit walkthrough, explanation, and a **Run this payload** button.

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

## Deploy to Cloudflare Pages (Git integration)

The Cloudflare deployment uses **two Pages projects from this same repo**: the app origin and the fake CDN origin. They must be separate origins so the "allowlisted third-party CDN" challenges keep their meaning.

### Project 1 — app

| Setting | Value |
|---|---|
| Project name | `csp-bypass-lab` |
| Production branch | `main` |
| Framework preset | `None` |
| Root directory | leave empty / `(repository root)` |
| **Build command** | `node scripts/build-app.mjs` |
| **Build output directory** | `dist/app` |

### Project 2 — fake CDN

| Setting | Value |
|---|---|
| Project name | `csp-bypass-lab-cdn` |
| Production branch | `main` |
| Framework preset | `None` |
| Root directory | leave empty / `(repository root)` |
| **Build command** | `node scripts/build-cdn.mjs` |
| **Build output directory** | `dist/cdn` |

After both deployments finish, open **https://csp-bypass-lab.pages.dev**. The app worker automatically uses `https://csp-bypass-lab-cdn.pages.dev` as the fake CDN origin.

If you choose different project names, set these environment variables on the Pages projects (then redeploy):

- App project: `CDN_ORIGIN = https://<your-cdn-project>.pages.dev`
- CDN project: `APP_ORIGIN = https://<your-app-project>.pages.dev`

Deployment notes:

- The app Pages Function serves all dynamic routes (`/ch/01/` … `/ch/13/`, `/api/*`, `/trusted/go`, `/leaks`) and static lab assets. The CDN Pages Function serves `/jsonp`, `/angular.min.js`, `/evil.js`, `/assets/app.js`, and `/leak`.
- Challenge 13's `/leak` request hits the CDN origin, which redirects it to the app origin's `/api/leak` so the leak log and solved state stay together.
- Solved/leak state is kept by the app worker (in-memory + Cloudflare Cache API). Use `/api/reset` to clear it.
- The local `lab.py` server is unchanged and still works offline.

## How to use it

1. Open a challenge from the dashboard.
2. Read the policy shown at the top (this is the real policy enforced on that page).
3. Open **Show Inst**, read the explanation, then either click **Run this payload** or paste the payload into the target app's form yourself.
4. Payloads call `win()` — a lab helper that beacons the server and pops an alert. The challenge flips to **SOLVED ✅** automatically (real-world equivalent: `alert(document.domain)`, cookie theft, etc.).
5. Keep DevTools Console open while testing: blocked loads print the exact CSP directive that blocked them.
6. Challenge 13 is solved when your CSS leaks the full 4-digit PIN to the CDN — watch the **Leak log** at `/leaks`.

The dashboard also contains a condensed **“Read a CSP in 60 seconds”** workflow, a directive cheat sheet, and common traps.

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
│   └── lab.js              # win() helper, status polling, dashboard badges
├── cloudflare/
│   ├── app-worker.mjs      # Pages Function source for the app origin
│   └── cdn-worker.mjs      # Pages Function source for the fake CDN origin
├── scripts/
│   ├── build-app.mjs       # copies app worker + static assets to dist/app
│   └── build-cdn.mjs       # copies CDN worker + angular.min.js to dist/cdn
└── README.md
```

`dist/` is generated by the build scripts and is git-ignored.

## Useful endpoints (lab internals)

- `/leaks` — fake CDN request log used by Challenge 13
- `/api/status` — JSON of solved challenges
- `/api/reset` — clear progress and leak log
- `http://localhost:8001/` — fake CDN index (lists hosted endpoints: `/jsonp`, `/angular.min.js`, `/evil.js`, `/assets/app.js`, `/leak`)
