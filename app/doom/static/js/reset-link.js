/* Move an email password-reset token from the URL fragment into the form body (#371).
 *
 * Reset links encode https://<PUBLIC_BASE_URL>/reset/email#<token>. Keeping the token
 * in the fragment prevents it from travelling in query strings, Referer headers, or
 * proxy logs (ASVS 5.0.0-14.2.1). This copies it into the form field, scrubs the
 * address bar with replaceState, and lets the person choose their new password.
 *
 * Progressive enhancement: with JavaScript off, the token input stays visible and the
 * token from the email can be pasted by hand.
 */
(function () {
  "use strict";

  var form = document.getElementById("email-reset-form");
  var wrapper = document.getElementById("reset-token-field");
  var status = document.getElementById("reset-link-status");
  if (!form || !wrapper) {
    return;
  }

  var field = form.querySelector('input[name="token"]');
  if (!field) {
    return;
  }

  /* Must agree with validation.PASSWORD_RESET_TOKEN_PATTERN (32 bytes URL-safe = 43 chars). */
  var RESET_TOKEN = /^[A-Za-z0-9_-]{43}$/;

  var token = "";
  try {
    token = decodeURIComponent(window.location.hash.replace(/^#/, ""));
  } catch (err) {
    token = "";
  }

  if (!token) {
    return;
  }

  if (!RESET_TOKEN.test(token)) {
    if (status) {
      status.hidden = false;
      status.textContent = "That reset link does not look valid. Paste the token by hand or request a new link.";
    }
    return;
  }

  field.value = token;
  wrapper.hidden = true;

  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, "", window.location.pathname);
  } else {
    window.location.hash = "";
  }

  if (status) {
    status.hidden = false;
    status.textContent = "Reset link loaded. Enter your new password below.";
  }

  var pw = form.querySelector('input[name="new_password"]');
  if (pw) {
    pw.focus();
  }
})();
