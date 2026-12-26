/* A "Copy" button for text the page already shows (#309).
 *
 * The button is in the markup with the hidden attribute and is revealed here only
 * when the browser can copy, so without JavaScript or clipboard access the page
 * has no dead control. The text is selected on failure so it can be copied by hand.
 */
(function () {
  "use strict";
  var buttons = document.querySelectorAll("[data-copy-target]");
  if (!buttons.length || !navigator.clipboard || !navigator.clipboard.writeText) {
    return;
  }
  Array.prototype.forEach.call(buttons, function (button) {
    var target = document.getElementById(button.getAttribute("data-copy-target"));
    if (!target) { return; }
    button.hidden = false;
    var label = button.textContent;
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(target.textContent.trim()).then(function () {
        button.textContent = "Copied";
        window.setTimeout(function () { button.textContent = label; }, 2000);
      }, function () {
        var range = document.createRange();
        range.selectNodeContents(target);
        var selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = "Press and hold to copy";
      });
    });
  });
})();
