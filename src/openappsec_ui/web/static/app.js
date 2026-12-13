// Send the CSRF token with every htmx request.
document.addEventListener("htmx:configRequest", function (event) {
  var meta = document.querySelector('meta[name="csrf"]');
  if (meta) {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});
