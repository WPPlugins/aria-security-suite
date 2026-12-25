(function () {
  'use strict';

  if (typeof ariasesuWebAuthn === 'undefined') {
    return;
  }

  function b64urlToBuf(b64url) {
    var b64 = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) {
      b64 += '=';
    }
    var bin = window.atob(b64);
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      arr[i] = bin.charCodeAt(i);
    }
    return arr.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return window.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function apiPost(path, body, sendNonce) {
    var headers = { 'Content-Type': 'application/json' };
    if (sendNonce !== false && ariasesuWebAuthn.nonce) {
      headers['X-WP-Nonce'] = ariasesuWebAuthn.nonce;
    }
    var res = await fetch(ariasesuWebAuthn.root + path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify(body || {})
    });
    var data = null;
    try {
      data = await res.json();
    } catch (e) {
      if (!res.ok) {
        throw new Error('Request failed (HTTP ' + res.status + ').');
      }
      throw new Error('Invalid server response.');
    }
    if (!res.ok && data && !data.error && data.message) {
      data.error = data.message;
    }
    return data;
  }

  document.addEventListener('DOMContentLoaded', function () {
    // 1. Login with Passkey button on wp-login.php
    var loginBtn = document.getElementById('ariasesu-passkey-login');
    var loginStatus = document.getElementById('ariasesu-passkey-status');
    if (loginBtn) {
      if (!window.PublicKeyCredential) {
        loginBtn.disabled = true;
        if (loginStatus) {
          loginStatus.textContent = 'Passkeys are not supported in this browser.';
        }
      } else {
        loginBtn.addEventListener('click', async function () {
          try {
            loginBtn.disabled = true;
            if (loginStatus) loginStatus.textContent = 'Waiting for authenticator…';
            var userInput = document.getElementById('user_login');
            var username = userInput ? userInput.value.trim() : '';
            var opts = await apiPost('login/options', { username: username }, false);
            if (!opts || !opts.challenge) {
              throw new Error((opts && (opts.error || opts.message)) || 'Could not initialize passkey sign-in.');
            }
            var publicKey = {
              challenge: b64urlToBuf(opts.challenge),
              rpId: opts.rpId,
              timeout: opts.timeout || 60000,
              userVerification: opts.userVerification || 'required'
            };
            if (Array.isArray(opts.allowCredentials) && opts.allowCredentials.length > 0) {
              publicKey.allowCredentials = opts.allowCredentials.map(function (c) {
                return { type: c.type, id: b64urlToBuf(c.id) };
              });
            }
            var cred = await navigator.credentials.get({ publicKey: publicKey });
            if (!cred) {
              throw new Error('Authentication cancelled.');
            }
            var verify = await apiPost('login/verify', {
              token: opts.token,
              id: cred.id,
              clientDataJSON: bufToB64url(cred.response.clientDataJSON),
              authenticatorData: bufToB64url(cred.response.authenticatorData),
              signature: bufToB64url(cred.response.signature)
            }, false);
            if (verify && verify.ok && verify.redirect) {
              window.location.href = verify.redirect;
              return;
            }
            throw new Error((verify && verify.error) || 'Passkey verification failed.');
          } catch (err) {
            if (loginStatus) {
              loginStatus.textContent = err && err.message ? err.message : 'Passkey sign-in failed.';
            }
            loginBtn.disabled = false;
          }
        });
      }
    }

    // 2. Register Passkey button on User Profile
    var regBtn = document.getElementById('ariasesu-passkey-register');
    var regStatus = document.getElementById('ariasesu-passkey-reg-status');
    if (regBtn) {
      if (!window.PublicKeyCredential) {
        regBtn.disabled = true;
        if (regStatus) regStatus.textContent = 'Passkeys require HTTPS and a WebAuthn-capable browser.';
      } else {
        regBtn.addEventListener('click', async function () {
          try {
            regBtn.disabled = true;
            if (regStatus) regStatus.textContent = 'Follow your browser prompt…';
            var labelInput = document.getElementById('ariasesu-passkey-label');
            var label = labelInput ? labelInput.value.trim() : '';
            var opts = await apiPost('register/options', {});
            if (!opts || !opts.challenge) {
              throw new Error((opts && opts.error) || 'Failed to start passkey registration.');
            }
            var publicKey = {
              challenge: b64urlToBuf(opts.challenge),
              rp: opts.rp,
              user: {
                id: b64urlToBuf(opts.user.id),
                name: opts.user.name,
                displayName: opts.user.displayName
              },
              pubKeyCredParams: opts.pubKeyCredParams,
              timeout: opts.timeout || 60000,
              attestation: opts.attestation || 'none',
              authenticatorSelection: opts.authenticatorSelection || { userVerification: 'preferred' },
              excludeCredentials: (opts.excludeCredentials || []).map(function (c) {
                return { type: c.type, id: b64urlToBuf(c.id) };
              })
            };
            var cred = await navigator.credentials.create({ publicKey: publicKey });
            if (!cred) {
              throw new Error('Registration cancelled.');
            }
            var verify = await apiPost('register/verify', {
              label: label || 'Passkey',
              clientDataJSON: bufToB64url(cred.response.clientDataJSON),
              attestationObject: bufToB64url(cred.response.attestationObject)
            });
            if (verify && verify.ok) {
              window.location.reload();
              return;
            }
            throw new Error((verify && verify.error) || 'Passkey registration failed.');
          } catch (err) {
            if (regStatus) regStatus.textContent = err && err.message ? err.message : 'Error registering passkey.';
            regBtn.disabled = false;
          }
        });
      }
    }

    // 3. Delete Passkey buttons on User Profile
    document.querySelectorAll('.ariasesu-passkey-delete').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var id = btn.getAttribute('data-id');
        if (!id) return;
        btn.disabled = true;
        try {
          var res = await apiPost('credentials/delete', { id: id });
          if (res && res.ok) {
            window.location.reload();
          } else {
            btn.disabled = false;
          }
        } catch (err) {
          btn.disabled = false;
        }
      });
    });
  });
})();
