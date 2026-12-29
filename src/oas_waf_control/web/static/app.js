// Send the CSRF token with every htmx request.
document.addEventListener("htmx:configRequest", function (event) {
  var meta = document.querySelector('meta[name="csrf"]');
  if (meta) {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});

// Colors by hand: light, dark, or as the device says. theme.js applies the choice on the next page.
document.addEventListener("DOMContentLoaded", function () {
  var group = document.querySelector(".theme");
  if (!group) {
    return;
  }
  function mark() {
    var current = document.documentElement.dataset.theme || "";
    group.querySelectorAll("button").forEach(function (button) {
      button.setAttribute("aria-pressed", String(button.dataset.themeChoice === current));
    });
  }
  group.hidden = false;
  mark();
  group.addEventListener("click", function (event) {
    var button = event.target.closest("button");
    if (!button) {
      return;
    }
    var choice = button.dataset.themeChoice;
    if (choice) {
      document.documentElement.dataset.theme = choice;
    } else {
      delete document.documentElement.dataset.theme;
    }
    try {
      if (choice) {
        localStorage.setItem("theme", choice);
      } else {
        localStorage.removeItem("theme");
      }
    } catch (error) { /* storage blocked: the choice holds for this page */ }
    mark();
  });
});

// The number of groups waiting for a decision, in both menus.
document.addEventListener("htmx:afterSwap", function (event) {
  if (event.target.id !== "open-count") {
    return;
  }
  var answer = event.target.querySelector("[data-count]");
  document.querySelectorAll("[data-open-count]").forEach(function (badge) {
    badge.textContent = answer ? answer.dataset.count : "";
    badge.title = (answer && answer.dataset.label) || "";
  });
});

// Events: where the pane is next to the list, a group opens there. On smaller screens, with a
// modifier key or without scripts, the link opens the event's own page.
document.addEventListener("click", function (event) {
  var link = event.target.closest && event.target.closest("a[data-pane]");
  var pane = document.getElementById("pane");
  if (!link || !pane || !window.htmx || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey ||
      window.getComputedStyle(pane).display === "none") {
    return;
  }
  event.preventDefault();
  pane.inert = true; // until the chosen group is there: the form in it still belongs to the one before
  window.htmx.ajax("GET", link.dataset.pane, { target: pane, swap: "innerHTML show:none" });
  document.querySelectorAll("a[data-pane]").forEach(function (other) {
    var chosen = other === link;
    other.closest(".grp").classList.toggle("selected", chosen);
    if (chosen) {
      other.setAttribute("aria-current", "true");
    } else {
      other.removeAttribute("aria-current");
    }
  });
});
document.addEventListener("htmx:afterSwap", function (event) {
  var pane = event.target;
  if (pane.id === "pane") {
    var chosen = document.querySelector('a[data-pane][aria-current="true"]');
    if (!chosen || chosen.dataset.pane === event.detail.pathInfo.requestPath) {
      pane.inert = false;
    }
    pane.scrollTop = 0;
  }
});
// If the group cannot be loaded into the pane, open its page: that one says why.
document.addEventListener("htmx:responseError", openPage);
document.addEventListener("htmx:sendError", openPage);
function openPage(event) {
  if (event.detail.target && event.detail.target.id === "pane") {
    var link = document.querySelector('a[data-pane][aria-current="true"]');
    if (link) {
      window.location.href = link.href;
    }
  }
}

// Charts: one stop for the Tab key, the arrow keys go from bar to bar.
document.addEventListener("keydown", function (event) {
  var bar = event.target.closest && event.target.closest("svg.chart .col");
  if (!bar || (event.key !== "ArrowRight" && event.key !== "ArrowLeft")) {
    return;
  }
  var next = event.key === "ArrowRight" ? bar.nextElementSibling : bar.previousElementSibling;
  if (next && next.classList.contains("col")) {
    event.preventDefault();
    bar.setAttribute("tabindex", "-1");
    next.setAttribute("tabindex", "0");
    next.focus();
  }
});

// ... and what a bar stands for is shown beside it, for the pointer and for the keyboard.
(function () {
  var tip = null;
  function hide() {
    if (tip) {
      tip.remove();
      tip = null;
    }
  }
  function show(event) {
    var bar = event.target.closest && event.target.closest("svg.chart .col");
    if (!bar) {
      hide();
      return;
    }
    hide();
    var title = bar.querySelector("title");
    if (title) {
      title.remove(); // or the browser shows it a second time
    }
    tip = document.createElement("div");
    tip.className = "tip";
    tip.setAttribute("aria-hidden", "true"); // the bar has the same words as its name
    tip.textContent = bar.getAttribute("aria-label");
    document.body.appendChild(tip);
    var box = bar.getBoundingClientRect();
    var left = Math.min(Math.max(8, box.left + box.width / 2 - tip.offsetWidth / 2), window.innerWidth - tip.offsetWidth - 8);
    tip.style.left = left + window.scrollX + "px";
    tip.style.top = box.top + window.scrollY - tip.offsetHeight - 6 + "px";
  }
  document.addEventListener("pointerover", show);
  document.addEventListener("focusin", show);
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      hide();
    }
  });
})();

// Changing a host's mode asks for confirmation, then submits the form.
document.addEventListener("change", function (event) {
  var select = event.target;
  var form = select.closest && select.closest("form.mode-form");
  if (!form || select.name !== "mode") {
    return;
  }
  var label = select.options[select.selectedIndex].text;
  // before anything is blocked, the server shows a page with what happens
  if (select.value.indexOf("prevent") === 0 || window.confirm("Set the mode for " + form.dataset.label + " to " + label + "?")) {
    form.submit();
  } else {
    select.value = select.dataset.current;
  }
});

// Forms with data-confirm ask before they are sent. A form that is sent cannot be sent again
// until the answer is there: a double click would otherwise save once and then show the error of
// the second request ("changed in the meantime", "already in the list").
document.addEventListener("submit", function (event) {
  var form = event.target;
  if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (event.defaultPrevented || form.dataset.sending) {
    if (form.dataset.sending) {
      event.preventDefault();
    }
    return;
  }
  // a disabled button is not sent with the form: keep the one that was clicked as a hidden field
  var clicked = event.submitter;
  if (clicked && clicked.name) {
    var carry = document.createElement("input");
    carry.type = "hidden";
    carry.name = clicked.name;
    carry.value = clicked.value;
    carry.dataset.submitter = "1";
    form.appendChild(carry);
  }
  form.dataset.sending = "1";
  form.setAttribute("aria-busy", "true");
  form.querySelectorAll('button[type="submit"], button:not([type]), input[type="submit"]').forEach(function (button) {
    if (!button.disabled) {
      button.disabled = true;
      button.dataset.locked = "1";
    }
  });
  // the clicked button may sit outside the form (form="..."), like a row's Hide button
  if (clicked && !clicked.disabled) {
    clicked.disabled = true;
    clicked.dataset.locked = "1";
  }
});
// Coming back to a page from the browser's cache: its forms can be sent again.
window.addEventListener("pageshow", function () {
  document.querySelectorAll("form[data-sending]").forEach(function (form) {
    delete form.dataset.sending;
    form.removeAttribute("aria-busy");
    form.querySelectorAll("input[data-submitter]").forEach(function (input) { input.remove(); });
  });
  document.querySelectorAll("[data-locked]").forEach(function (button) {
    button.disabled = false;
    delete button.dataset.locked;
  });
});

// A part of a page that cannot be loaded says so, instead of staying as it was.
document.addEventListener("htmx:responseError", showRequestError);
document.addEventListener("htmx:sendError", showRequestError);
function showRequestError(event) {
  var target = event.detail.target;
  if (!target || target.id === "pane") {
    return; // the pane opens the group's own page instead, see openPage
  }
  var xhr = event.detail.xhr;
  var status = xhr ? xhr.status : 0;
  if (target.id === "open-count") {
    document.querySelectorAll("[data-open-count]").forEach(function (badge) {
      badge.textContent = "?";
      badge.title = "Not known: the count could not be loaded";
    });
    return;
  }
  var text = status ? (xhr.responseText || xhr.statusText || "").trim().slice(0, 300) : "";
  var message = document.createElement("div");
  message.className = "note error";
  message.setAttribute("role", "alert");
  message.textContent = status
    ? "The request failed (" + status + ")" + (text && text.charAt(0) !== "<" ? ": " + text : ".") + " "
    : "The server could not be reached. Check the connection and try again. ";
  if (status === 401) {
    var link = document.createElement("a");
    link.href = "/login?next=" + encodeURIComponent(window.location.pathname + window.location.search);
    link.textContent = "Sign in again";
    message.appendChild(link);
  }
  var place = target.id === "policy-status" || target.tagName === "SPAN" ? null : target;
  if (place) {
    place.replaceChildren(message);
  } else {
    var main = document.getElementById("main");
    var old = main && main.querySelector(":scope > .note[data-request-error]");
    if (old) {
      old.remove();
    }
    message.dataset.requestError = requestKey(target);
    if (main) {
      main.prepend(message);
    }
  }
}

// ... and stops saying so once the same part loads again.
document.addEventListener("htmx:afterRequest", function (event) {
  var target = event.detail.target;
  var main = document.getElementById("main");
  var note = main && main.querySelector(":scope > .note[data-request-error]");
  if (event.detail.successful && target && note && note.dataset.requestError === requestKey(target)) {
    note.remove();
  }
});
function requestKey(target) {
  return target.id || target.tagName;
}

// The button that closed a message is gone with it: go on from the top of the page, not from nowhere.
document.addEventListener("htmx:afterSwap", function (event) {
  var path = event.detail.pathInfo && event.detail.pathInfo.requestPath;
  var main = document.getElementById("main");
  if (main && path && path.indexOf("/settings/messages/") === 0) {
    main.focus({ preventScroll: true });
  }
});

// A preview shows one set of inputs: clear it as soon as the exception form changes.
// Editing an unchecked condition checks its field automatically.
document.addEventListener("input", function (event) {
  var target = event.target;
  var form = target.closest && target.closest("#exception-form, form.quick");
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
  if (field) {
    field.value = value;
    field.rows = Math.max(value.split("\n").length, 1);
    field.focus();
    field.dispatchEvent(new Event("input", { bubbles: true })); // checks the field's box, see above
  }
});

// New exception: the suggested effect follows the checkboxes (Skip with Parameter, Value or Rule, Allow
// otherwise) until the user picks an effect themselves.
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
  if (target.name === "fields") {
    var named = form.querySelector('input[name="fields"]:is([value="paramName"], [value="paramValue"], [value="protectionName"]):checked');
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
  if (event.target.name === "access" && event.target.type === "checkbox" && event.target.checked &&
      event.target.closest && event.target.closest("#access-choices")) {
    var group = event.target.closest("#access-choices");
    var exclusive = event.target.dataset.exclusive === "1";
    group.querySelectorAll('input[name="access"]').forEach(function (box) {
      if (box !== event.target && (exclusive || box.dataset.exclusive === "1")) {
        box.checked = false;
      }
    });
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
    var box = row.querySelector("input.choose");
    if (row.hidden && box) {
      box.checked = false; // nothing that cannot be seen is chosen
    }
  });
});

// Sorting and filtering: a choice applies at once, and empty fields stay out of the address.
document.addEventListener("change", function (event) {
  var form = event.target.closest && event.target.closest("form[data-list]");
  if (form && event.target.tagName === "SELECT") {
    form.requestSubmit();
  }
});
document.addEventListener("formdata", function (event) {
  if (event.target.matches("form[data-list]")) {
    Array.from(event.formData.entries()).forEach(function (entry) {
      if (!entry[1] && !/sort$/.test(entry[0])) {
        event.formData.delete(entry[0]);
      }
    });
  }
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

// The switch for the filters on a phone says whether they are open and also takes the Enter key.
(function () {
  var box = document.getElementById("show-filters");
  if (!box) {
    return;
  }
  function tell() { box.setAttribute("aria-expanded", String(box.checked)); }
  box.addEventListener("change", tell);
  box.addEventListener("keydown", function (event) {
    if (event.key === "Enter") {
      event.preventDefault();
      box.click();
    }
  });
  tell();
})();

// Trusted addresses: put the own address into the box.
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("button[data-add-address]").forEach(function (button) { button.hidden = false; });
});
document.addEventListener("click", function (event) {
  var button = event.target.closest && event.target.closest("button[data-add-address]");
  if (!button) {
    return;
  }
  var box = button.form.elements.address;
  if (box.value.split(/[\s,;]+/).indexOf(button.dataset.addAddress) < 0) {
    box.value = (box.value.trim() ? box.value.replace(/\s+$/, "") + "\n" : "") + button.dataset.addAddress;
  }
  box.focus();
});
