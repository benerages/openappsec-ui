// Runs before the page is drawn, so a theme chosen by hand does not flash in the other one first.
(function () {
  try {
    var theme = localStorage.getItem("theme");
    if (theme === "light" || theme === "dark") {
      document.documentElement.dataset.theme = theme;
    }
  } catch (error) { /* storage blocked: follow the device */ }
})();
