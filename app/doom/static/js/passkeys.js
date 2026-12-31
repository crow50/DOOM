/* WebAuthn / FIDO2 passkey registration and sign-in (#372).
 *
 * Progressive enhancement:
 * - On /login, the "Sign in with a passkey" button stays hidden unless the browser
 *   exposes PublicKeyCredential.
 * - On /account/passkeys, submitting the enrolment form re-authenticates first,
 *   calls navigator.credentials.create(), and posts the attestation back with the
 *   CSRF token in X-CSRFToken.
 *
 * No inline scripts and no inline styles (CSP script-src 'self').
 */
(function () {
  "use strict";

  function b64urlToBytes(value) {
    var base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    var pad = base64.length % 4;
    if (pad) {
      base64 += "====".slice(pad);
    }
    var raw = window.atob(base64);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) {
      out[i] = raw.charCodeAt(i);
    }
    return out;
  }

  function bytesToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function csrfTokenFrom(root) {
    var input = (root || document).querySelector('input[name="csrf_token"]');
    return input ? input.value : "";
  }

  function postJson(url, body, csrf) {
    return window.fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRFToken": csrf
      },
      body: JSON.stringify(body)
    }).then(function (resp) {
      return resp.json().catch(function () {
        return { error: "Unexpected response from server." };
      }).then(function (data) {
        return { ok: resp.ok, status: resp.status, data: data };
      });
    });
  }

  function supported() {
    return Boolean(
      window.PublicKeyCredential &&
      navigator.credentials &&
      typeof navigator.credentials.get === "function" &&
      typeof navigator.credentials.create === "function"
    );
  }

  function friendlyError(err, fallback) {
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      return "Passkey prompt was cancelled or timed out. Try again.";
    }
    if (err && err.name === "InvalidStateError") {
      return "This authenticator is already registered for your account.";
    }
    return fallback;
  }

  /* ---------- Sign in with a passkey (/login) ---------- */
  function initLogin() {
    var panel = document.getElementById("passkey-login-panel");
    var button = document.getElementById("passkey-login-button");
    var status = document.getElementById("passkey-login-status");
    if (!panel || !button || !supported()) {
      return;
    }

    panel.hidden = false;

    button.addEventListener("click", function () {
      var beginUrl = panel.getAttribute("data-begin-url");
      var completeUrl = panel.getAttribute("data-complete-url");
      var csrf = csrfTokenFrom(document);
      var nextInput = document.querySelector('input[name="next"]');
      var nextTarget = nextInput ? nextInput.value : "";

      button.disabled = true;
      if (status) {
        status.textContent = "Follow your browser's passkey prompt…";
      }

      postJson(beginUrl, { next: nextTarget }, csrf)
        .then(function (res) {
          if (!res.ok) {
            throw new Error(res.data.error || "Could not start passkey sign-in.");
          }
          if (res.data.redirect) {
            window.location.assign(res.data.redirect);
            return null;
          }
          var pk = res.data.options.publicKey;
          pk.challenge = b64urlToBytes(pk.challenge);
          if (Array.isArray(pk.allowCredentials)) {
            pk.allowCredentials = pk.allowCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64urlToBytes(c.id) });
            });
          }
          return navigator.credentials.get({ publicKey: pk });
        })
        .then(function (cred) {
          if (!cred) {
            return null;
          }
          var payload = {
            id: cred.id,
            rawId: bytesToB64url(cred.rawId),
            type: cred.type,
            response: {
              clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
              authenticatorData: bytesToB64url(cred.response.authenticatorData),
              signature: bytesToB64url(cred.response.signature),
              userHandle: cred.response.userHandle
                ? bytesToB64url(cred.response.userHandle)
                : null
            }
          };
          return postJson(completeUrl, payload, csrf);
        })
        .then(function (res) {
          if (!res) {
            return;
          }
          if (!res.ok) {
            throw new Error(res.data.error || "Passkey sign-in failed.");
          }
          window.location.assign(res.data.redirect || "/");
        })
        .catch(function (err) {
          button.disabled = false;
          if (status) {
            status.textContent = err instanceof Error && err.message && err.name === "Error"
              ? err.message
              : friendlyError(err, "Passkey sign-in failed. Try again or use your password.");
          }
        });
    });
  }

  /* ---------- Enrol a passkey (/account/passkeys) ---------- */
  function initRegister() {
    var form = document.getElementById("passkey-register-form");
    var status = document.getElementById("passkey-register-status");
    if (!form) {
      return;
    }

    var submitBtn = form.querySelector('input[type="submit"], button[type="submit"]');
    if (!supported()) {
      if (submitBtn) {
        submitBtn.disabled = true;
      }
      if (status) {
        status.textContent = "This browser does not support WebAuthn passkeys.";
      }
      return;
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();

      var beginUrl = form.getAttribute("data-begin-url");
      var completeUrl = form.getAttribute("data-complete-url");
      var csrf = csrfTokenFrom(form);
      var nameInput = form.querySelector('input[name="name"]');
      var pwInput = form.querySelector('input[name="current_password"]');
      var codeInput = form.querySelector('input[name="code"]');
      var signOutInput = form.querySelector('input[name="sign_out_others"]');

      var beginPayload = {
        name: nameInput ? nameInput.value : "",
        current_password: pwInput ? pwInput.value : "",
        code: codeInput ? codeInput.value : "",
        sign_out_others: Boolean(signOutInput && signOutInput.checked)
      };

      if (submitBtn) {
        submitBtn.disabled = true;
      }
      if (status) {
        status.textContent = "Verifying your credentials…";
      }

      postJson(beginUrl, beginPayload, csrf)
        .then(function (res) {
          if (!res.ok) {
            throw new Error(res.data.error || "Could not start passkey setup.");
          }
          if (status) {
            status.textContent = "Follow your browser's prompt to create the passkey…";
          }
          var pk = res.data.options.publicKey;
          pk.challenge = b64urlToBytes(pk.challenge);
          pk.user.id = b64urlToBytes(pk.user.id);
          if (Array.isArray(pk.excludeCredentials)) {
            pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64urlToBytes(c.id) });
            });
          }
          return navigator.credentials.create({ publicKey: pk });
        })
        .then(function (cred) {
          if (!cred) {
            return null;
          }
          var transports =
            cred.response && typeof cred.response.getTransports === "function"
              ? cred.response.getTransports()
              : [];
          var payload = {
            id: cred.id,
            rawId: bytesToB64url(cred.rawId),
            type: cred.type,
            response: {
              clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
              attestationObject: bytesToB64url(cred.response.attestationObject),
              transports: transports
            }
          };
          return postJson(completeUrl, payload, csrf);
        })
        .then(function (res) {
          if (!res) {
            return;
          }
          if (!res.ok) {
            throw new Error(res.data.error || "Could not finish passkey setup.");
          }
          window.location.assign(res.data.redirect || "/account/passkeys");
        })
        .catch(function (err) {
          if (submitBtn) {
            submitBtn.disabled = false;
          }
          if (status) {
            status.textContent = err instanceof Error && err.message && err.name === "Error"
              ? err.message
              : friendlyError(err, "Passkey setup failed. Try again.");
          }
        });
    });
  }

  initLogin();
  initRegister();
})();
