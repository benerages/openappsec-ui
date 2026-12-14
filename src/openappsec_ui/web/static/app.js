// Send the CSRF token with every htmx request.
document.addEventListener("htmx:configRequest", function (event) {
  var meta = document.querySelector('meta[name="csrf"]');
  if (meta) {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});

// Changing a host's mode asks for confirmation, then submits the form.
document.addEventListener("change", function (event) {
  var select = event.target;
  var form = select.closest && select.closest("form.mode-form");
  if (!form || select.name !== "mode") {
    return;
  }
  var label = select.options[select.selectedIndex].text;
  if (window.confirm("Set the mode for " + form.dataset.label + " to " + label + "?")) {
    form.submit();
  } else {
    select.value = select.dataset.current;
  }
});

// Forms with data-confirm ask before they are sent.
document.addEventListener("submit", function (event) {
  var form = event.target;
  if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
  }
});

// A preview shows one set of inputs: clear it as soon as the exception form changes.
document.addEventListener("input", function (event) {
  var form = event.target.closest && event.target.closest("#exception-form");
  var preview = document.getElementById("preview");
  if (form && preview && preview.innerHTML) {
    preview.innerHTML = '<p class="note">The inputs changed. Click "Preview change" again to see the new diff.</p>';
  }
});
