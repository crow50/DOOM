/* Label mode (D-72): tick boxes only while picking.
 *
 * Browsing a list shows no tick boxes. "Print labels" (or "Check out several") turns them
 * on and raises a bar at the foot of the screen; Cancel, or Escape, puts everything back.
 *
 * Progressive enhancement: the page is written with its tick boxes and bars in place, so
 * without script it works as it did before (ticks always on show, the old buttons).
 * This script only hides them until a mode is chosen. The ticks keep the form each page
 * gave them; the sheet address for a label run is built here from whatever is ticked.
 */
(function () {
  "use strict";

  var starts = Array.prototype.slice.call(document.querySelectorAll("[data-pick-start]"));
  var boxes = Array.prototype.slice.call(document.querySelectorAll("input.batch-select"));
  var labelBar = document.querySelector('[data-pick-bar="labels"]');
  var checkoutBar = document.querySelector('[data-pick-bar="checkout"]');
  if (!starts.length || !boxes.length || !labelBar) {
    return;
  }

  var mode = null;
  var printButton = labelBar.querySelector("[data-pick-print]");
  var hint = labelBar.querySelector("[data-pick-hint]");
  var lastStart = null;

  function ticked() {
    return boxes.filter(function (box) { return box.checked && !box.hidden; });
  }

  function refresh() {
    var n = ticked().length;
    if (printButton) {
      printButton.textContent = "Print " + n + " label" + (n === 1 ? "" : "s");
      printButton.disabled = n === 0;
    }
    if (hint) {
      hint.hidden = n > 0;
    }
  }

  function setMode(next) {
    mode = next;
    document.body.classList.toggle("picking", Boolean(next));
    boxes.forEach(function (box) {
      /* Checking out is for items; a place cannot be checked out. */
      var show = next === "labels" || (next === "checkout" && box.name === "item_id");
      box.hidden = !show;
      if (!show) {
        box.checked = false;
      }
    });
    labelBar.hidden = next !== "labels";
    if (checkoutBar) {
      checkoutBar.hidden = next !== "checkout";
    }
    starts.forEach(function (start) { start.hidden = Boolean(next); });
    refresh();
  }

  /* Script is running, so label mode replaces the old always-there print button. */
  Array.prototype.forEach.call(document.querySelectorAll(".batch-print"), function (button) {
    button.hidden = true;
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-pick-cancel]"), function (button) {
    button.hidden = false;
  });
  setMode(null);

  starts.forEach(function (start) {
    start.addEventListener("click", function () {
      lastStart = start;
      setMode(start.getAttribute("data-pick-start"));
      var first = boxes.filter(function (box) { return !box.hidden; })[0];
      if (first) {
        first.focus();
      }
    });
  });

  function cancel() {
    setMode(null);
    if (lastStart) {
      lastStart.focus();
    }
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-pick-cancel]"), function (button) {
    button.addEventListener("click", cancel);
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && mode) {
      cancel();
    }
  });
  boxes.forEach(function (box) { box.addEventListener("change", refresh); });

  /* The ticks belong to different forms on different pages (the checkout form, or this
   * bar), so the sheet address is built here: every ticked box becomes a field of this
   * GET form unless it already belongs to it. */
  labelBar.addEventListener("submit", function () {
    Array.prototype.forEach.call(
      labelBar.querySelectorAll("input[data-pick-field]"),
      function (field) { field.remove(); }
    );
    ticked().forEach(function (box) {
      if (box.form === labelBar) {
        return;
      }
      var field = document.createElement("input");
      field.type = "hidden";
      field.name = box.name;
      field.value = box.value;
      field.setAttribute("data-pick-field", "");
      labelBar.appendChild(field);
    });
  });
})();
