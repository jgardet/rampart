(function () {
  'use strict';
  var b2a = function (s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var b = atob(s), u = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    return u.buffer;
  };
  var a2b = function (buf) {
    var u = new Uint8Array(buf), s = '';
    for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  function post(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || 'Request failed');
        return j;
      });
    });
  }
  function fail(e) {
    var box = document.getElementById('pk-err');
    if (!box) return;
    box.textContent = (e && e.name === 'NotAllowedError') ? 'The passkey request was cancelled or timed out.' : (e && e.message) || 'Something went wrong.';
    box.hidden = false;
  }
  function decodeCreate(o) {
    var p = o.publicKey;
    p.challenge = b2a(p.challenge);
    p.user.id = b2a(p.user.id);
    (p.excludeCredentials || []).forEach(function (c) { c.id = b2a(c.id); });
    return o;
  }
  function decodeGet(o) {
    var p = o.publicKey;
    p.challenge = b2a(p.challenge);
    (p.allowCredentials || []).forEach(function (c) { c.id = b2a(c.id); });
    return o;
  }
  function encCreate(c) {
    return {
      id: c.id, rawId: a2b(c.rawId), type: c.type, extensions: c.getClientExtensionResults(),
      response: { attestationObject: a2b(c.response.attestationObject), clientDataJSON: a2b(c.response.clientDataJSON) }
    };
  }
  function encGet(c) {
    var r = c.response;
    return {
      id: c.id, rawId: a2b(c.rawId), type: c.type, extensions: c.getClientExtensionResults(),
      response: {
        authenticatorData: a2b(r.authenticatorData), clientDataJSON: a2b(r.clientDataJSON),
        signature: a2b(r.signature), userHandle: r.userHandle ? a2b(r.userHandle) : null
      }
    };
  }
  var supported = !!(window.PublicKeyCredential && navigator.credentials);

  // sign-in page
  var login = document.getElementById('pk-login');
  if (login && supported) {
    login.hidden = false;
    login.addEventListener('click', function () {
      var form = login.form, params = {};
      form.querySelectorAll('input[type=hidden]').forEach(function (i) { params[i.name] = i.value; });
      var username = form.elements.username.value;
      if (!username) { fail(new Error('Enter your username first.')); return; }
      post(login.dataset.start, { username: username })
        .then(function (s) {
          return navigator.credentials.get(decodeGet(s.options)).then(function (cred) {
            return post(login.dataset.finish, { cid: s.cid, credential: encGet(cred), params: params });
          });
        })
        .then(function (r) { window.location.href = r.redirect; })
        .catch(fail);
    });
  }

  // account page
  var add = document.getElementById('add-passkey');
  if (add) {
    if (supported) { document.getElementById('pk-add').hidden = false; }
    else { document.getElementById('pk-unsupported').hidden = false; }
    add.addEventListener('click', function () {
      post(add.dataset.start, {})
        .then(function (s) {
          return navigator.credentials.create(decodeCreate(s.options)).then(function (cred) {
            return post(add.dataset.finish, { cid: s.cid, name: document.getElementById('pk-name').value, credential: encCreate(cred) });
          });
        })
        .then(function () { window.location.reload(); })
        .catch(fail);
    });
    document.querySelectorAll('[data-delete]').forEach(function (b) {
      b.addEventListener('click', function () {
        post(b.dataset.url, { id: b.dataset.delete }).then(function () { window.location.reload(); }).catch(fail);
      });
    });
  }
})();
