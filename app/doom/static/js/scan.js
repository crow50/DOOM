/* Barcode scanning.
 *
 * Uses the browser's native BarcodeDetector where it exists, mirroring how
 * nfc.js handles Web NFC: feature-detected, with the plain text field as the
 * fallback. No vendored library, so script-src 'self' holds unchanged.
 *
 * The scanner is full screen, like the photo camera: a modal <dialog> with the
 * live picture, four corner brackets, and Cancel. Only the part of the picture
 * inside the brackets is handed to the detector, so aiming is real: a code
 * outside them is not read.
 *
 * SECURITY - the important part.
 *
 * A barcode is not a number. Code128 and QR encode arbitrary bytes, anyone can
 * print one, and it arrives wearing the authority of a physical object, which
 * is exactly why it gets trusted when it should not be. `rawValue` is hostile
 * input.
 *
 * Two rules follow, and both are enforced again on the server:
 *
 *   1. Only the short allowlist below is accepted (4-40 letters, digits and
 *      . _ -). Anything else is refused outright rather than sanitised, because
 *      a stored hostile value is only a delayed one. Our own QR labels hold a
 *      URL, so they can never pass, and QR is not among the formats read anyway.
 *   2. A scanned value is NEVER navigated to. Our own QR labels resolve to
 *      share URLs, so a scanner that followed what it read would happily open
 *      an attacker's page from a sticker.
 */
(function () {
  "use strict";

  var panel = document.getElementById("scan-panel");
  if (!panel) { return; }

  var input = panel.querySelector('input[name="barcode"]');
  var button = document.getElementById("scan-start");
  var status = document.getElementById("scan-status");
  var dialog = document.getElementById("scan-dialog");
  var video = document.getElementById("scan-live");
  var reticle = document.getElementById("scan-reticle");
  var prompt = document.getElementById("scan-prompt");
  var cancel = document.getElementById("scan-cancel");

  /* Same shape as validation.BARCODE_RE (D-76). The server re-checks; this only
     avoids a pointless round trip and gives immediate feedback. */
  var CODE = /^[A-Za-z0-9._-]{4,40}$/;
  var WANTED = ["ean_13", "ean_8", "upc_a", "upc_e", "code_128", "code_39", "code_93", "codabar", "itf"];
  var AIM = "Line the barcode up inside the brackets";

  function say(message, kind, link) {
    status.textContent = message || "";
    status.className = "scan-status muted small " + (kind || "");
    /* A path on this site only: the server sent it, but a value that arrives
       from a response is checked before it becomes a link. */
    if (link && /^\/[^\/\\]/.test(link.href)) {
      var a = document.createElement("a");
      a.href = link.href;
      a.textContent = link.text;
      status.appendChild(document.createTextNode(" "));
      status.appendChild(a);
    }
  }

  if (!("BarcodeDetector" in window) || !dialog || typeof dialog.showModal !== "function") {
    button.disabled = true;
    say("This browser cannot scan barcodes - type the code instead.");
    return;
  }

  var stream = null;
  var timer = null;
  var detector = null;
  var canvas = document.createElement("canvas");

  /* The part of the camera frame under the brackets, in the frame's own pixels.
     The picture fills the screen with object-fit: cover, so some of it is cropped
     off; this undoes that. */
  function aimedRegion() {
    var vw = video.videoWidth, vh = video.videoHeight;
    if (!vw || !vh) { return null; }
    var box = video.getBoundingClientRect();
    var aim = reticle.getBoundingClientRect();
    var scale = Math.max(box.width / vw, box.height / vh);
    var offX = (vw * scale - box.width) / 2;
    var offY = (vh * scale - box.height) / 2;
    var sx = Math.max(0, (aim.left - box.left + offX) / scale);
    var sy = Math.max(0, (aim.top - box.top + offY) / scale);
    var sw = Math.min(vw - sx, aim.width / scale);
    var sh = Math.min(vh - sy, aim.height / scale);
    return sw > 8 && sh > 8 ? { x: sx, y: sy, w: sw, h: sh } : null;
  }

  function stop() {
    if (timer) { window.clearTimeout(timer); timer = null; }
    if (stream) {
      stream.getTracks().forEach(function (t) { t.stop(); });
      stream = null;
    }
    video.srcObject = null;
    if (dialog.open) { dialog.close(); }
  }

  function lookUp(raw) {
    /* Ask the server what it knows. Note what does NOT happen: the scanned
       value is never treated as a URL and never navigated to. */
    fetch("/items/barcode/" + encodeURIComponent(raw), {
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data) { return; }
        if (data.source === "local") {
          /* Editing an item: its own barcode is not news. */
          if (panel.dataset.self && data.item_url === panel.dataset.self) {
            say("This item already has that barcode.", "ok");
            return;
          }
          say("You already have this: " + data.name + ".", "ok",
              data.item_url ? { href: data.item_url, text: "Open it" } : null);
          return;
        }
        if (data.source === "remote" && data.name) {
          var nameField = document.querySelector('input[name="name"]');
          /* A suggestion, not an assignment: only fill an empty field, and
             leave it editable. */
          if (nameField && !nameField.value) { nameField.value = data.name; }
          say("Suggested from " + data.provider + " - edit if wrong.", "ok");
        }
      })
      .catch(function () { /* lookup is best effort */ });
  }

  function found(raw) {
    stop();
    input.value = raw;
    say("Read " + raw + ".", "ok");
    if (navigator.vibrate) { navigator.vibrate(60); }
    lookUp(raw);
  }

  function tick() {
    if (!stream) { return; }
    var region = aimedRegion();
    if (!region) { timer = window.setTimeout(tick, 150); return; }

    /* No bigger than the detector needs: a full-resolution crop is slow and no more readable. */
    var width = Math.min(1280, Math.round(region.w));
    canvas.width = width;
    canvas.height = Math.max(1, Math.round(region.h * width / region.w));
    canvas.getContext("2d").drawImage(video, region.x, region.y, region.w, region.h, 0, 0, canvas.width, canvas.height);

    detector.detect(canvas)
      .then(function (codes) {
        for (var i = 0; i < codes.length; i++) {
          var raw = String(codes[i].rawValue || "").trim();
          /* The choke point. Anything outside the allowlist is refused and
             discarded - never stored, never sent, never followed. */
          if (CODE.test(raw)) { found(raw); return; }
        }
        prompt.textContent = codes.length
          ? "That code has characters DOOM does not accept. Try another."
          : AIM;
        timer = window.setTimeout(tick, codes.length ? 600 : 150);
      })
      .catch(function () { timer = window.setTimeout(tick, 400); });
  }

  function begin() {
    var supported = window.BarcodeDetector.getSupportedFormats
      ? window.BarcodeDetector.getSupportedFormats() : Promise.resolve(WANTED);
    return supported.then(function (have) {
      var formats = WANTED.filter(function (f) { return have.indexOf(f) !== -1; });
      detector = new window.BarcodeDetector(formats.length ? { formats: formats } : undefined);
      return navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" }, width: { ideal: 1920 }, height: { ideal: 1080 } }
      });
    }).then(function (s) {
      stream = s;
      /* Keep the picture sharp as the phone moves, where the camera lets us ask. */
      var track = s.getVideoTracks()[0];
      if (track && track.applyConstraints) {
        track.applyConstraints({ advanced: [{ focusMode: "continuous" }] }).catch(function () {});
      }
      video.srcObject = s;
      prompt.textContent = AIM;
      dialog.showModal();
      return video.play();
    }).then(function () {
      tick();
    });
  }

  button.addEventListener("click", function () {
    say("");
    begin().catch(function () {
      stop();
      say("Could not open the camera - type the code instead.", "error");
    });
  });

  cancel.addEventListener("click", function () { stop(); say("Scanning cancelled."); });
  /* Escape, or the phone's Back gesture, closes the dialog: let go of the camera. */
  dialog.addEventListener("cancel", function () { stop(); });
  dialog.addEventListener("close", function () { stop(); });
  window.addEventListener("pagehide", stop);
})();
