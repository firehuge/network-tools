/* WebAuthn / FIDO2 browser side (B-06). Static file: the CSP allows no inline script. Same-origin requests only; nothing is loaded from elsewhere.
   Buttons: <button data-wa="register"> on /me/security-keys, <button data-wa="login"> on /login/mfa. */
(function () {
  'use strict';
  function b2buf(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a.buffer; }
  function buf2b(buf) { var a = new Uint8Array(buf), s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function csrf() { var m = document.querySelector('meta[name=csrf-token]'); return m ? m.getAttribute('content') : ''; }
  function post(url, body) {
    return fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf() }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { j._status = r.status; return j; }); });
  }
  function say(t) { var e = document.getElementById('wa-status'); if (e) e.textContent = t; }
  function failText(e) { return e && e.name === 'NotAllowedError' ? 'Cancelled or timed out.' : (e && e.message) || 'Failed.'; }
  function descs(list) { return (list || []).map(function (c) { c.id = b2buf(c.id); return c; }); }

  function register(btn) {
    var pw = document.getElementById('wa-password'), nm = document.getElementById('wa-name'), kd = document.getElementById('wa-kind');
    if (!window.PublicKeyCredential) { say('This browser does not support security keys.'); return; }
    if (!pw || !pw.value) { say('Enter your password first.'); return; }
    btn.disabled = true; say('Contacting the server…');
    post('/me/webauthn/register/options', { password: pw.value, kind: kd ? kd.value : 'key' }).then(function (o) {
      if (!o.challenge) throw new Error(o.error || 'Could not start (' + o._status + ')');
      o.challenge = b2buf(o.challenge); o.user.id = b2buf(o.user.id); o.excludeCredentials = descs(o.excludeCredentials);
      say('Touch your security key or confirm on this device…');
      return navigator.credentials.create({ publicKey: o });
    }).then(function (c) {
      var r = c.response;
      return post('/me/webauthn/register/verify', { name: nm ? nm.value : '', credential: {
        id: c.id, rawId: buf2b(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || null, clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
        response: { clientDataJSON: buf2b(r.clientDataJSON), attestationObject: buf2b(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] } } });
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || 'Registration failed');
      window.location.href = '/me/security-keys?msg=Security+key+added';
    }).catch(function (e) { say(failText(e)); btn.disabled = false; });
  }

  function login(btn) {
    if (!window.PublicKeyCredential) { say('This browser does not support security keys.'); return; }
    btn.disabled = true; say('Contacting the server…');
    post('/login/webauthn/options').then(function (o) {
      if (!o.challenge) throw new Error(o.error || 'Could not start (' + o._status + ')');
      o.challenge = b2buf(o.challenge); o.allowCredentials = descs(o.allowCredentials);
      say('Touch your security key or confirm on this device…');
      return navigator.credentials.get({ publicKey: o });
    }).then(function (c) {
      var r = c.response;
      return post('/login/webauthn/verify', { credential: {
        id: c.id, rawId: buf2b(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || null, clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
        response: { clientDataJSON: buf2b(r.clientDataJSON), authenticatorData: buf2b(r.authenticatorData), signature: buf2b(r.signature), userHandle: r.userHandle ? buf2b(r.userHandle) : null } } });
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || 'Sign-in failed');
      window.location.href = j.next || '/';
    }).catch(function (e) { say(failText(e)); btn.disabled = false; });
  }

  function sayFido(t) { var e = document.getElementById('fido-status') || document.getElementById('wa-status'); if (e) e.textContent = t; }

  function passkeyRegister(btn) {
    var lbl = document.getElementById('fido-label');
    if (!window.PublicKeyCredential) { sayFido('This browser does not support passkeys or security keys.'); return; }
    btn.disabled = true; sayFido('Contacting the server…');
    post('/auth/webauthn/register/begin', {}).then(function (o) {
      if (!o.challenge) throw new Error(o.error || 'Could not start (' + o._status + ')');
      o.challenge = b2buf(o.challenge); o.user.id = b2buf(o.user.id); o.excludeCredentials = descs(o.excludeCredentials);
      sayFido('Touch your security key or confirm on this device…');
      return navigator.credentials.create({ publicKey: o });
    }).then(function (c) {
      var r = c.response;
      return post('/auth/webauthn/register/finish', { label: lbl ? lbl.value : '', credential: {
        id: c.id, rawId: buf2b(c.rawId), type: c.type,
        response: { clientDataJSON: buf2b(r.clientDataJSON), attestationObject: buf2b(r.attestationObject) } } });
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || 'Registration failed');
      window.location.href = '/me/security-keys?msg=Passkey+registered';
    }).catch(function (e) { sayFido(failText(e)); btn.disabled = false; });
  }

  function passkeyLogin(btn) {
    var userEl = document.getElementById('lg_user');
    if (!window.PublicKeyCredential) { say('This browser does not support passkeys or security keys.'); return; }
    btn.disabled = true; say('Contacting the server…');
    post('/auth/webauthn/login/begin', { username: userEl ? userEl.value : '' }).then(function (o) {
      if (!o.challenge) throw new Error(o.error || 'Could not start (' + o._status + ')');
      o.challenge = b2buf(o.challenge); o.allowCredentials = descs(o.allowCredentials);
      say('Touch your security key or confirm on this device…');
      return navigator.credentials.get({ publicKey: o });
    }).then(function (c) {
      var r = c.response;
      return post('/auth/webauthn/login/finish', { credential: {
        id: c.id, rawId: buf2b(c.rawId), type: c.type,
        response: { clientDataJSON: buf2b(r.clientDataJSON), authenticatorData: buf2b(r.authenticatorData), signature: buf2b(r.signature) } } });
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || 'Sign-in failed');
      window.location.href = j.next || '/';
    }).catch(function (e) { say(failText(e)); btn.disabled = false; });
  }

  document.addEventListener('click', function (ev) {
    var b = ev.target && ev.target.closest ? ev.target.closest('[data-wa]') : null;
    if (!b) return;
    ev.preventDefault();
    var mode = b.getAttribute('data-wa');
    if (mode === 'register') register(b);
    else if (mode === 'login') login(b);
    else if (mode === 'passkey-register') passkeyRegister(b);
    else if (mode === 'passkey-login') passkeyLogin(b);
  });
})();
