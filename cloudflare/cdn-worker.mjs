// Cloudflare Pages advanced-mode worker for the CSP Bypass Lab fake CDN origin.
// Intentionally vulnerable teaching lab (JSONP, evil JS, leak redirect).

const GIF = Uint8Array.from(atob('R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=='), (c) => c.charCodeAt(0));
const JSONP_CALLBACK_RE = /^[A-Za-z_$][A-Za-z0-9_$.]*$/;
// Only Challenge 06 uses this CDN's JSONP endpoint for its flag. The flag is
// returned only when the request comes from the Challenge 06 page.
const FLAG_06 = '401EG{7ru57_7h3_cdn_17_w1ll_c4ll_y0u_b4ck}';

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;' }[c]));
}

function first(params, key, def = '') {
  const vals = params.getAll(key);
  return vals.length ? vals[0] : def;
}

function baseHeaders(extra) {
  return Object.assign({
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  }, extra || {});
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: baseHeaders({ 'Content-Type': 'text/html; charset=utf-8' }),
  });
}

function jsResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: baseHeaders({ 'Content-Type': 'application/javascript; charset=utf-8' }),
  });
}

function redirectResponse(location, status = 302) {
  return new Response(null, {
    status,
    headers: { Location: location, 'Cache-Control': 'no-store' },
  });
}

function noContent() {
  return new Response(null, { status: 204 });
}

function refererPath(request) {
  const ref = request.headers.get('Referer');
  if (!ref) return '';
  try { return new URL(ref).pathname; } catch (e) { return ''; }
}

function jsonpJsResponse(cb, payload, flag, cid) {
  // No cookie is ever set: the flag reaches the player only as the JSONP callback
  // argument when the payload script executes on the challenge page.
  return cb + '(' + JSON.stringify(payload) + ');\n';
}

function hasSidCookie(request) {
  const cookie = String(request.headers.get('Cookie') || '');
  return /(^|;\s*)lab_sid=[0-9a-f]{32}(;|$)/.test(cookie);
}

function notFound() {
  return htmlResponse(
    '<!doctype html><meta charset=utf-8><title>404</title>' +
    "<body style='font-family:sans-serif;padding:2rem'>" +
    '<h1>404</h1><p>Nothing here. <a href="/">Fake CDN index</a></p></body>',
    404
  );
}

function evilJs(cid) {
  cid = String(cid == null ? '' : cid).replace(/\D/g, '').slice(0, 2) || '00';
  return (
    '(async function () {\n' +
    '  var id = ' + JSON.stringify(cid) + ';\n' +
    "  var t = '';\n" +
    '  for (var i = 0; i < 50; i++) {\n' +
    "    t = document.documentElement.dataset.labCanary || '';\n" +
    '    if (t) break;\n' +
    '    await new Promise(function (r) { setTimeout(r, 100); });\n' +
    '  }\n' +
    '  try {\n' +
    "    var r = await fetch(location.origin + '/api/prove', {\n" +
    "      method: 'POST',\n" +
    "      headers: { 'Content-Type': 'application/json' },\n" +
    '      body: JSON.stringify({ c: id, t: t })\n' +
    '    });\n' +
    '    var d = await r.json();\n' +
    "    if (d && d.flag) alert('CSP BYPASSED \u2705 \u2014 flag: ' + d.flag);\n" +
    "    else alert('CSP BYPASSED \u2705 \u2014 external script executed, but proof failed');\n" +
    '  } catch (e) {\n' +
    "    alert('CSP BYPASSED \u2705 \u2014 external script executed (id ' + id + ')');\n" +
    '  }\n' +
    '})();\n'
  );
}

function appOriginFor(request, url, env) {
  const fromEnv = env && env.APP_ORIGIN;
  if (fromEnv) return String(fromEnv).replace(/\/+$/, '');
  const ref = request.headers.get('Referer');
  if (ref) {
    try {
      const r = new URL(ref);
      if (r.origin !== url.origin) return r.origin;
    } catch (e) {}
  }
  const host = url.hostname;
  if (host === 'localhost' || host === '127.0.0.1') {
    return url.protocol + '//' + host + ':8788';
  }
  // Production custom domain: cdn.csp.egyptorigin.com -> app at csp.egyptorigin.com.
  // (Stripping the leading "cdn." label works for any <cdn-label>.<app-host> pairing.)
  if (host.startsWith('cdn.')) {
    return url.protocol + '//' + host.slice('cdn.'.length);
  }
  if (host.endsWith('.workers.dev')) {
    const labels = host.split('.');
    let name = labels[0];
    if (name.endsWith('-cdn')) name = name.slice(0, -4);
    return url.protocol + '//' + name + '.' + labels.slice(1).join('.');
  }
  if (host.endsWith('-cdn.pages.dev')) {
    return 'https://' + host.slice(0, -'-cdn.pages.dev'.length) + '.pages.dev';
  }
  return 'https://csp.egyptorigin.com';
}

async function serveAsset(request, env, assetPath, contentType) {
  if (!env || !env.ASSETS) return null;
  try {
    const u = new URL(request.url);
    u.pathname = assetPath;
    u.search = '';
    const res = await env.ASSETS.fetch(new Request(u.toString(), { method: 'GET' }));
    if (!res.ok) return null;
    const buf = await res.arrayBuffer();
    return new Response(buf, {
      status: 200,
      headers: baseHeaders({ 'Content-Type': contentType }),
    });
  } catch (e) {
    return null;
  }
}

async function route(request, env, url) {
  const path = url.pathname;
  const params = url.searchParams;

  if (path === '/favicon.ico') {
    return noContent();
  }

  if (path === '/') {
    return htmlResponse(
      '<!doctype html><meta charset=utf-8><title>Fake CDN</title>' +
      "<body style='font-family:system-ui,sans-serif;background:#0b1020;color:#e6ecff;padding:2rem'>" +
      '<h1>Fake CDN origin (' + esc(url.host) + ')</h1>' +
      '<p>This origin is allowlisted by some challenges.</p><ul>' +
      '<li><code>/jsonp?callback=NAME</code> — JSONP endpoint</li>' +
      '<li><code>/angular.min.js</code> — AngularJS 1.6.9</li>' +
      '<li><code>/evil.js?c=12</code> — attacker JavaScript helper used by gadgets</li>' +
      '<li><code>/assets/app.js</code> — attacker <code>assets/app.js</code> used by base-uri hijack</li>' +
      '<li><code>/leak?d=...</code> — logs requests for Challenge 13 (see app /leaks)</li>' +
      '</ul></body>'
    );
  }

  if (path === '/jsonp') {
    const cb = first(params, 'callback');
    if (!JSONP_CALLBACK_RE.test(cb)) {
      return jsResponse('/* callback must be a simple JS identifier */', 400);
    }
    if (refererPath(request) === '/ch/06/' && hasSidCookie(request)) {
      return jsResponse(jsonpJsResponse(cb, FLAG_06, FLAG_06, '06'));
    }
    const payload = {
      provider: 'fake-cdn',
      ok: true,
      hint: 'JSONP endpoint on an allowlisted origin — callback executed!',
    };
    return jsResponse(jsonpJsResponse(cb, payload));
  }

  if (path === '/angular.min.js') {
    const res = await serveAsset(request, env, '/angular.min.js', 'application/javascript; charset=utf-8');
    return res || notFound();
  }

  if (path === '/evil.js') {
    const cid = first(params, 'c', '12');
    return jsResponse(evilJs(cid));
  }

  if (path === '/assets/app.js') {
    return jsResponse(evilJs('10'));
  }

  if (path === '/leak') {
    // Cross-origin CSS background-image request lands here. Redirect it to the app
    // origin's /api/leak so the state/log lives with the app worker.
    const appOrigin = appOriginFor(request, url, env);
    return redirectResponse(appOrigin + '/api/leak' + url.search);
  }

  return notFound();
}

export default {
  async fetch(request, env, ctx) {
    const method = request.method;
    if (method !== 'GET' && method !== 'HEAD') {
      return new Response('Method Not Allowed', {
        status: 405,
        headers: { Allow: 'GET, HEAD', 'Cache-Control': 'no-store' },
      });
    }
    const url = new URL(request.url);
    let res = await route(request, env, url);
    if (method === 'HEAD') {
      res = new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers });
    }
    return res;
  },
};
