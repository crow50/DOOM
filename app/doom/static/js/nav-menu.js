/* The account menu in the masthead is a <details>, which opens and closes without script. This only
 * closes it when you tap anywhere else or press Escape, as a menu should. */
(function () {
  "use strict";
  var menu = document.querySelector(".nav-menu");
  if (!menu) { return; }
  document.addEventListener("click", function (event) {
    if (menu.open && !menu.contains(event.target)) { menu.open = false; }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && menu.open) {
      menu.open = false;
      var summary = menu.querySelector("summary");
      if (summary) { summary.focus(); }
    }
  });
})();
