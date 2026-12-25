/* Add photos to an Item or a Location the moment they are chosen (#47).
 *
 * Progressive enhancement. The form this drives is a plain multipart form
 * post that already works without any script: pick a file, press Upload, the
 * page reloads. Everything here only removes steps. It never decides what a
 * file is: the server reads the bytes, scans them and re-encodes them, and
 * `accept` and `capture` on the inputs only steer the picker (T-12). The size
 * and count checks below exist to save a pointless upload, not to protect
 * anything.
 *
 * One request per file, so each file gets its own progress bar and its own
 * result, and a rejected file is named next to itself rather than in a flash
 * message after a reload. The requests go to the same route as the plain post,
 * with the CSRF token from the form and `Accept: application/json`.
 */
(function () {
  "use strict";

  var forms = document.querySelectorAll("form[data-photo-add]");
  for (var i = 0; i < forms.length; i++) {
    enhance(forms[i]);
  }

  function enhance(form) {
    var results = form.querySelector("[data-photo-results]");
    var inputs = form.querySelectorAll("input[data-photo-input]");
    var token = (form.querySelector('input[name="csrf_token"]') || {}).value || "";
    var maxFiles = parseInt(form.getAttribute("data-max-files"), 10) || 10;
    var maxBytes = parseInt(form.getAttribute("data-max-bytes"), 10) || 0;
    var isRow = form.getAttribute("data-photo-add") === "row";
    if (!results || !inputs.length || !window.XMLHttpRequest || !window.FormData) {
      return;  /* Leave the plain form alone. */
    }

    form.classList.add("photo-add-live");

    for (var j = 0; j < inputs.length; j++) {
      inputs[j].addEventListener("change", onPick);
    }

    function onPick(event) {
      var input = event.target;
      var files = Array.prototype.slice.call(input.files || []);
      input.value = "";  /* The same photo can be chosen again. */
      if (!files.length) {
        return;
      }
      results.textContent = "";
      var pending = files.length;
      var stored = 0;
      var failed = 0;
      var lastThumb = null;

      files.forEach(function (file, index) {
        var tile = makeTile(file);
        results.appendChild(tile.li);
        if (index >= maxFiles) {
          fail(tile, "Only " + maxFiles + " photos at a time. Add the rest again.");
          return finished(false);
        }
        if (maxBytes && file.size > maxBytes) {
          fail(tile, "Too large (" + megabytes(file.size) + " MB). The limit is " +
            megabytes(maxBytes) + " MB.");
          return finished(false);
        }
        send(file, tile, function (ok, thumb) {
          if (thumb) {
            lastThumb = thumb;
          }
          finished(ok);
        });
      });

      function finished(ok) {
        if (ok) {
          stored += 1;
        } else {
          failed += 1;
        }
        pending -= 1;
        if (pending > 0) {
          return;
        }
        if (stored && !failed && !isRow) {
          window.setTimeout(function () { window.location.reload(); }, 700);
          return;
        }
        if (stored && isRow && lastThumb) {
          showRowThumb(lastThumb);
        }
        if (stored && failed) {
          addReload();
        }
      }
    }

    function makeTile(file) {
      var li = document.createElement("li");
      li.className = "photo-add-tile";
      var img = document.createElement("img");
      img.className = "photo-add-preview";
      img.alt = "";
      img.width = 48;
      img.height = 48;
      var body = document.createElement("span");
      body.className = "photo-add-body";
      var name = document.createElement("span");
      name.className = "photo-add-name";
      name.textContent = file.name;
      var status = document.createElement("span");
      status.className = "photo-add-status muted small";
      status.textContent = "Waiting";
      var bar = document.createElement("progress");
      bar.max = 100;
      bar.value = 0;
      bar.setAttribute("aria-label", "Upload progress for " + file.name);
      body.appendChild(name);
      body.appendChild(status);
      body.appendChild(bar);
      li.appendChild(img);
      li.appendChild(body);
      preview(file, img);
      return { li: li, status: status, bar: bar };
    }

    /* A small thumbnail drawn from the file on this device, as a data: URL
     * (the page's Content-Security-Policy allows data: images and not blob:).
     * Shrinking it first keeps a 10 MB photo from becoming a 13 MB string. */
    function preview(file, img) {
      if (!window.createImageBitmap) {
        return;
      }
      window.createImageBitmap(file).then(function (bitmap) {
        var side = 96;
        var scale = Math.min(1, side / Math.max(bitmap.width, bitmap.height));
        var canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(bitmap.width * scale));
        canvas.height = Math.max(1, Math.round(bitmap.height * scale));
        canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        img.src = canvas.toDataURL("image/jpeg", 0.7);
        if (bitmap.close) {
          bitmap.close();
        }
      }).catch(function () { /* No preview; the upload does not need one. */ });
    }

    function send(file, tile, done) {
      var body = new FormData();
      body.append("csrf_token", token);
      body.append("file", file, file.name);
      var xhr = new XMLHttpRequest();
      xhr.open("POST", form.getAttribute("action"));
      xhr.setRequestHeader("Accept", "application/json");
      xhr.setRequestHeader("X-CSRFToken", token);
      tile.status.textContent = "Uploading";
      xhr.upload.onprogress = function (e) {
        if (e.lengthComputable) {
          tile.bar.value = Math.round((e.loaded * 100) / e.total);
          if (e.loaded >= e.total) {
            tile.status.textContent = "Checking";
          }
        }
      };
      xhr.onerror = function () {
        fail(tile, "Could not reach the server. Try again.");
        done(false);
      };
      xhr.onload = function () {
        var data = null;
        try {
          data = JSON.parse(xhr.responseText);
        } catch (err) {
          data = null;
        }
        var first = data && data.results && data.results[0];
        if (xhr.status >= 200 && xhr.status < 300 && first && first.ok) {
          tile.li.classList.add("photo-add-done");
          tile.status.textContent = "Added";
          tile.bar.value = 100;
          tile.bar.hidden = true;
          done(true, first.thumbnail_url);
          return;
        }
        var message = (first && first.error) ||
          (data && (data.error || data.detail)) ||
          "The upload failed (" + xhr.status + ").";
        fail(tile, message);
        done(false);
      };
      xhr.send(body);
    }

    function fail(tile, message) {
      tile.li.classList.add("photo-add-failed");
      tile.status.textContent = message;
      tile.status.classList.remove("muted");
      tile.status.setAttribute("role", "alert");
      tile.bar.hidden = true;
    }

    /* In a list row, show the new photo where the row's thumbnail goes, so the
     * row reads as done without a reload. */
    function showRowThumb(url) {
      var row = form.closest("li");
      if (!row || !url) {
        return;
      }
      var existing = row.querySelector("img.result-thumb");
      if (existing) {
        return;
      }
      var img = document.createElement("img");
      img.className = "result-thumb";
      img.src = url;
      img.alt = "";
      img.width = 36;
      img.height = 36;
      row.insertBefore(img, row.firstChild);
    }

    function addReload() {
      var li = document.createElement("li");
      var button = document.createElement("button");
      button.type = "button";
      button.className = "button button-small button-quiet";
      button.textContent = "Show the added photos";
      button.addEventListener("click", function () { window.location.reload(); });
      li.appendChild(button);
      results.appendChild(li);
    }
  }

  function megabytes(bytes) {
    return (Math.round((bytes / (1024 * 1024)) * 10) / 10).toString();
  }
})();
