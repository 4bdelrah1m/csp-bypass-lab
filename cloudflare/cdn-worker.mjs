// Cloudflare Pages advanced-mode worker for the CSP Bypass Lab fake CDN origin.
// Intentionally vulnerable teaching lab (JSONP, evil JS, leak redirect).

const GIF = Uint8Array.from(atob('R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=='), (c) => c.charCodeAt(0));
const JSONP_CALLBACK_RE = /^[A-Za-z_$][A-Za-z0-9_$.]*$/;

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
    '(function () {\n' +
    '  var id = ' + JSON.stringify(cid) + ';\n' +
    "  (new Image()).src = location.origin + '/api/win?c=' + encodeURIComponent(id) + '&t=' + Date.now();\n" +
    '  setTimeout(function () {\n' +
    "    try { alert('CSP BYPASSED \u2705 \u2014 external script executed (id ' + id + ')'); } catch (e) {}\n" +
    '  }, 30);\n' +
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
  if (host.endsWith('.workers.dev')) {
    const labels = host.split('.');
    let name = labels[0];
    if (name.endsWith('-cdn')) name = name.slice(0, -4);
    return url.protocol + '//' + name + '.' + labels.slice(1).join('.');
  }
  if (host.endsWith('-cdn.pages.dev')) {
    return 'https://' + host.slice(0, -'-cdn.pages.dev'.length) + '.pages.dev';
  }
  return 'https://csp-bypass-lab.pages.dev';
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
    const payload = {
      provider: 'fake-cdn',
      ok: true,
      hint: 'JSONP endpoint on an allowlisted origin — callback executed!',
    };
    return jsResponse(cb + '(' + JSON.stringify(payload) + ');\n');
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
