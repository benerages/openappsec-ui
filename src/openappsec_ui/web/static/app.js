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
// Editing an unchecked condition checks its field automatically.
document.addEventListener("input", function (event) {
  var target = event.target;
  var form = target.closest && target.closest("#exception-form");
  if (!form) {
    return;
  }
  if (target.name && target.name.indexOf("cond_") === 0 && target.value.trim()) {
    var key = target.name.slice(5);
    var box = form.querySelector('input[name="fields"][value="' + key + '"]');
    if (box && !box.disabled && !box.checked) {
      box.checked = true;
      box.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }
  var preview = document.getElementById("preview");
  if (preview && preview.innerHTML) {
    preview.innerHTML = '<p class="note">The inputs changed. Click "Preview change" again to see the new diff.</p>';
  }
});

// New exception: apply a suggested pattern into the matching condition field.
document.addEventListener("click", function (event) {
  var button = event.target.closest && event.target.closest("button[data-apply-field]");
  if (!button) {
    return;
  }
  var form = document.getElementById("exception-form");
  if (!form) {
    return;
  }
  var key = button.dataset.applyField;
  var value = button.dataset.applyValue || "";
  var field = form.querySelector('textarea[name="cond_' + key + '"]');
  var box = form.querySelector('input[name="fields"][value="' + key + '"]');
  if (field) {
    field.value = value;
    field.rows = Math.max(value.split("\n").length, 1);
    field.focus();
    field.dispatchEvent(new Event("input", { bubbles: true }));
  }
  if (box && !box.disabled && !box.checked) {
    box.checked = true;
    box.dispatchEvent(new Event("change", { bubbles: true }));
  }
});

// New exception: the suggested effect follows the Parameter and Value checkboxes (Skip with
// either, Allow without) until the user picks an effect themselves.
document.addEventListener("change", function (event) {
  var target = event.target;
  var form = target.closest && target.closest("#exception-form");
  var effect = form && form.querySelector("fieldset.effect[data-auto]");
  if (!effect) {
    return;
  }
  if (target.name === "action") {
    stopAuto(effect);
    return;
  }
  if (target.name === "fields" && (target.value === "paramName" || target.value === "paramValue")) {
    var named = form.querySelector('input[name="fields"][value="paramName"]:checked, input[name="fields"][value="paramValue"]:checked');
    var choice = effect.querySelector('input[name="action"][value="' + (named ? "skip" : "accept") + '"]');
    if (choice) {
      choice.checked = true;
    }
  }
});

// Picking an effect, also the one already selected, ends the automatic suggestion; the hidden
// "auto" field tells the server, so a rejected save keeps the user's choice.
function stopAuto(effect) {
  effect.removeAttribute("data-auto");
  var auto = effect.querySelector('input[name="auto"]');
  if (auto) {
    auto.value = "0";
  }
}

document.addEventListener("click", function (event) {
  var target = event.target;
  if (target.name !== "action" || !target.closest) {
    return;
  }
  var effect = target.closest("#exception-form fieldset.effect");
  if (effect) {
    stopAuto(effect);
  }
});

// Proxy host form: until a certificate is picked, suggest the one whose names cover the host.
document.addEventListener("input", function (event) {
  var target = event.target;
  if (target.name !== "host" || !target.closest || !target.closest("#proxy-form")) {
    return;
  }
  var select = target.form.querySelector('select[name="cert"]');
  if (!select || select.dataset.picked) {
    return;
  }
  var host = target.value.trim().toLowerCase();
  var parent = host.indexOf(".") > 0 ? host.slice(host.indexOf(".") + 1) : "";
  var match = "";
  Array.prototype.forEach.call(select.options, function (option) {
    var names = (option.dataset.names || "").toLowerCase().split(" ");
    if (!match && option.value && (names.indexOf(host) >= 0 || (parent && names.indexOf("*." + parent) >= 0))) {
      match = option.value;
    }
  });
  select.value = match;
});
document.addEventListener("change", function (event) {
  if (event.target.name === "cert" && event.target.closest && event.target.closest("#proxy-form")) {
    event.target.dataset.picked = "1";
    event.target.form.elements.cert_picked.value = "1"; // sent along, so an error page keeps the choice
  }
});

// Lists with a search field: show the rows that contain every word.
document.addEventListener("input", function (event) {
  var selector = event.target.dataset && event.target.dataset.filter;
  if (!selector) {
    return;
  }
  var words = event.target.value.toLowerCase().split(/\s+/);
  document.querySelectorAll(selector + " tbody tr").forEach(function (row) {
    var text = row.textContent.toLowerCase();
    row.hidden = !words.every(function (word) { return text.indexOf(word) >= 0; });
  });
});

// Access list form: add, remove and move rows. Without scripts the empty rows do.
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("button[data-row]").forEach(function (button) { button.hidden = false; });
});
document.addEventListener("click", function (event) {
  var button = event.target.closest && event.target.closest("button[data-row]");
  if (!button) {
    return;
  }
  var body = button.form.querySelector("table.rows tbody");
  var row = button.closest("tr");
  if (button.dataset.row === "up") {
    if (row.previousElementSibling) {
      body.insertBefore(row, row.previousElementSibling);
      button.focus();
    }
    return;
  }
  if (button.dataset.row === "remove" && body.rows.length > 1) {
    row.remove();
    return;
  }
  var target = button.dataset.row === "add" ? body.rows[0].cloneNode(true) : row;
  target.querySelectorAll("input").forEach(function (input) { input.value = ""; });
  target.querySelector("select").value = "allow";
  if (button.dataset.row === "add") {
    body.appendChild(target);
    target.querySelector('input[name="address"]').focus();
  }
});
