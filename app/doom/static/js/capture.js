/* Show what was chosen on the Add item form (#306).
 *
 * After the camera app returns, the file input holds the photo but nothing on
 * the page says so, and the Add item button can be below the fold: a person
 * could fairly think the photo was lost and take it again. This lists each
 * chosen photo with a small preview and a Remove, and brings the button into view.
 *
 * Progressive enhancement: the form works the same without it. Thumbnails are
 * drawn to a canvas and shown as data: URLs, because the Content-Security-Policy
 * allows data: images and not blob: (the same way photo-add.js does it).
 * A second pick adds to the first, so taking three photos in a row keeps all
 * three; where DataTransfer is missing the newest pick replaces the old one.
 */
(function () {
  "use strict";

  var input = document.getElementById("capture-file");
  var box = document.getElementById("capture-picked");
  var count = document.getElementById("capture-picked-count");
  var list = document.getElementById("capture-picked-list");
  if (!input || !box || !count || !list) { return; }

  var canSet = typeof window.DataTransfer === "function";
  var chosen = [];

  function same(a, b) {
    return a.name === b.name && a.size === b.size && a.lastModified === b.lastModified;
  }

  function write() {
    if (!canSet) { return; }
    var transfer = new window.DataTransfer();
    chosen.forEach(function (file) { transfer.items.add(file); });
    input.files = transfer.files;
  }

  function thumb(file, img) {
    if (!window.createImageBitmap) { return; }
    window.createImageBitmap(file).then(function (bitmap) {
      var side = 96;
      var scale = Math.min(1, side / Math.max(bitmap.width, bitmap.height));
      var canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      img.src = canvas.toDataURL("image/jpeg", 0.7);
      if (bitmap.close) { bitmap.close(); }
    }).catch(function () { /* No preview; the file is still attached. */ });
  }

  function render() {
    list.textContent = "";
    box.hidden = chosen.length === 0;
    if (!chosen.length) { count.textContent = ""; return; }

    count.textContent = chosen.length === 1
      ? "1 photo ready. Press Add item to save it."
      : chosen.length + " photos ready. Press Add item to save them.";

    chosen.forEach(function (file) {
      var li = document.createElement("li");
      li.className = "capture-picked-item";
      var img = document.createElement("img");
      img.alt = "";
      img.width = 48;
      img.height = 48;
      var name = document.createElement("span");
      name.className = "capture-picked-name small";
      name.textContent = file.name;
      var remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button-small button-quiet";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", "Remove " + file.name);
      remove.addEventListener("click", function () {
        chosen = chosen.filter(function (other) { return other !== file; });
        if (canSet) { write(); } else { input.value = ""; chosen = []; }
        render();
      });
      li.appendChild(img);
      li.appendChild(name);
      li.appendChild(remove);
      list.appendChild(li);
      thumb(file, img);
    });
  }

  input.addEventListener("change", function () {
    var picked = Array.prototype.slice.call(input.files || []);
    if (canSet) {
      picked.forEach(function (file) {
        if (!chosen.some(function (kept) { return same(kept, file); })) { chosen.push(file); }
      });
      write();
    } else {
      chosen = picked;
    }
    render();

    var submit = input.form && input.form.querySelector('[type="submit"]');
    if (chosen.length && submit && submit.scrollIntoView) {
      submit.scrollIntoView({ block: "nearest" });
    }
  });
})();
