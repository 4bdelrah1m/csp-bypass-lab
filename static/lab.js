/* CSP Lab UI helper. Loaded by every challenge page (from 'self', /trusted/ or with a nonce). */
(function () {
  'use strict';

  var me = document.currentScript;
  var cid = null;
  try {
    cid = new URL(me ? me.src : '', location.href).searchParams.get('c');
  } catch (e) {}

  // Fetch this session's proof canary for the current challenge. Exploit payloads
  // read it from document.documentElement.dataset.labCanary and send it to /api/prove;
  // the flag itself is never sent to the client except in the prove response.
  if (cid) {
    fetch(location.origin + '/api/canary?c=' + encodeURIComponent(cid), { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d && d.t) document.documentElement.dataset.labCanary = d.t;
      })
      .catch(function () {});
  }

  function paintChallenge(solved) {
    var pill = document.getElementById('solved-pill');
    if (pill) {
      if (solved) {
        pill.textContent = 'SOLVED ✅';
        pill.classList.add('solved');
      }
    }
    var banner = document.getElementById('solved-banner');
    if (banner) {
      banner.hidden = !solved;
      if (solved) banner.textContent = '✅ Solved — nice work! Reload to unlock the full Show Inst.';
    }
  }

  function initFlagForm() {
    var form = document.getElementById('flag-form');
    if (!form) return;
    var input = document.getElementById('flag-input');
    var result = document.getElementById('flag-result');
    var button = form.querySelector('button[type="submit"]');

    function setResult(text, state) {
      if (!result) return;
      result.textContent = text;
      result.className = 'flag-result' + (state ? ' ' + state : '');
    }

    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var value = input ? input.value.trim() : '';
      if (!value) {
        setResult('Type the flag your payload captures first.', 'err');
        if (input) input.focus();
        return;
      }
      var checkCid = form.getAttribute('data-cid') || cid || '';
      setResult('Checking…', '');
      if (button) button.disabled = true;
      fetch(location.origin + '/api/check?c=' + encodeURIComponent(checkCid) +
            '&flag=' + encodeURIComponent(value), { cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data && data.correct) {
            setResult('✅ Correct flag — verified and marked solved! Reloading to unlock Show Inst…', 'ok');
            paintChallenge(true);
            setTimeout(function () { location.reload(); }, 900);
          } else {
            setResult('❌ Wrong flag. Capture it with a working payload on this page and mind the leetspeak.', 'err');
          }
        })
        .catch(function () {
          setResult('⚠️ Could not reach the flag checker. Is the lab server still running?', 'err');
        })
        .then(function () {
          if (button) button.disabled = false;
        });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initFlagForm);
  } else {
    initFlagForm();
  }

  if (cid) {
    function poll() {
      fetch(location.origin + '/api/status', { cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (s) { paintChallenge(!!(s && s.solved && s.solved[cid])); })
        .catch(function () {});
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', poll);
    } else {
      poll();
    }
    setInterval(poll, 1200);
  } else {
    function dash() {
      fetch(location.origin + '/api/status', { cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (s) {
          var solved = (s && s.solved) || {};
          document.querySelectorAll('[data-badge]').forEach(function (el) {
            var id = el.getAttribute('data-badge');
            if (solved[id]) {
              el.textContent = 'SOLVED ✅';
              el.classList.add('solved');
            } else {
              el.textContent = 'Open →';
              el.classList.remove('solved');
            }
          });
        })
        .catch(function () {});
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', dash);
    } else {
      dash();
    }
    setInterval(dash, 2000);
  }
})();
