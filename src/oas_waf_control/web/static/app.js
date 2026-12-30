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
  var bar = event.target.closest && event.target.closest("svg.chart .col, svg.area .col");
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
  // several lines: the first one is the title, and a tab stands before a number
  function write(box, words) {
    var lines = words.split("\n");
    if (lines.length === 1) {
      box.textContent = words;
      return;
    }
    box.classList.add("lines");
    lines.forEach(function (line, i) {
      var row = document.createElement(i ? "span" : "b");
      line.split("\t").forEach(function (part) {
        var cell = document.createElement("i");
        cell.textContent = part;
        row.appendChild(cell);
      });
      box.appendChild(row);
    });
  }
  function show(event) {
    var bar = event.target.closest && event.target.closest("svg.chart .col, .cc, [data-tip]");
    if (!bar) {
      hide();
      return;
    }
    hide();
    var title = bar.querySelector("title");
    if (title) {
      title.remove(); // or the browser shows it a second time
    }
    if (bar.title) {
      bar.dataset.tip = bar.title;
      bar.removeAttribute("title");
    }
    var words = bar.dataset.tip || bar.getAttribute("aria-label");
    if (!words) {
      return;
    }
    tip = document.createElement("div");
    tip.className = "tip";
    tip.setAttribute("aria-hidden", "true"); // the bar has the same words as its name
    write(tip, words);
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
  if (select.value.indexOf("prevent") === 0 || window.confirm("Set " + form.dataset.label + " to “" + label + "”?")) {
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
// The forms can be sent again: after coming back to a page from the browser's cache, or if the user stayed on it.
function sendAgain() {
  document.querySelectorAll("form[data-sending]").forEach(function (form) {
    delete form.dataset.sending;
    form.removeAttribute("aria-busy");
    form.querySelectorAll("input[data-submitter]").forEach(function (input) { input.remove(); });
  });
  document.querySelectorAll("[data-locked]").forEach(function (button) {
    button.disabled = false;
    delete button.dataset.locked;
  });
}
window.addEventListener("pageshow", sendAgain);

// The settings: a form with data-watch says "Not saved" as soon as a field differs from what the page came with, and
// also after the server refused it. Leaving the page then brings the question of the browser.
function fieldDiffers(field) {
  if (!field.name || field.type === "hidden" || field.autocomplete === "current-password") {
    return false; // a browser fills in the present password by itself
  }
  if (field.type === "checkbox" || field.type === "radio") {
    return field.checked !== field.defaultChecked;
  }
  if (field.options) {
    var options = Array.from(field.options);
    var first = Math.max(0, options.findIndex(function (option) { return option.defaultSelected; }));
    return field.selectedIndex !== first;
  }
  return "defaultValue" in field && field.value !== field.defaultValue;
}
(function () {
  var leaving = null; // the row whose form is being sent, or was given up
  function isOpen(form) {
    return form.hasAttribute("data-refused") || Array.from(form.elements).some(fieldDiffers);
  }
  function tell(form) {
    var row = form.closest(".set-row"), open = isOpen(form);
    row.querySelectorAll("[data-unsaved]").forEach(function (sign) { sign.hidden = !open; });
    row.querySelectorAll("summary [data-saved]").forEach(function (sign) { sign.hidden = open; });
  }
  function all() { return Array.from(document.querySelectorAll("form[data-watch]")); }
  function look(event) {
    var form = event.target.form;
    if (form && form.matches("form[data-watch]")) {
      tell(form);
    }
  }
  document.addEventListener("input", look);
  document.addEventListener("change", look);
  window.addEventListener("pageshow", function () {
    leaving = null;
    all().forEach(tell); // a browser may have put back what was entered before
  });
  document.addEventListener("submit", function (event) {
    if (!event.defaultPrevented) {
      // another form of the same row, such as the one for a test message, does not take the entries along
      leaving = event.target.matches("[data-watch], .remover") ? event.target.closest(".set-row") : null;
    }
  });
  document.addEventListener("click", function (event) {
    var cancel = event.target.closest && event.target.closest("a[data-cancel]");
    if (!cancel) {
      return;
    }
    var form = cancel.closest("form"), row = form.closest(".set-row");
    if (form.hasAttribute("data-refused")) {
      leaving = row; // the page comes anew, with what is stored
      return;
    }
    event.preventDefault();
    form.reset();
    tell(form);
    row.open = false;
    row.querySelector("summary").focus();
  });
  window.addEventListener("beforeunload", function (event) {
    var lost = all().some(function (form) { return isOpen(form) && form.closest(".set-row") !== leaving; });
    if (lost) {
      event.preventDefault();
      setTimeout(function () { // only if the user stays
        leaving = null;
        sendAgain();
      }, 0);
    }
  });
})();

// An address of the settings can lead to something that is folded in, or to what was on the page Account before.
(function () {
  function go() {
    if (location.pathname === "/settings/users" && /^#(notify|channels)$/.test(location.hash)) {
      location.replace("/settings/notifications" + location.hash);
    }
    var place = /^#[\w-]+$/.test(location.hash) && document.getElementById(location.hash.slice(1));
    var fold = place && place.closest("details:not([open])");
    if (fold && fold !== place) {
      fold.open = true;
      place.scrollIntoView();
    }
  }
  document.addEventListener("DOMContentLoaded", go);
  window.addEventListener("hashchange", go);
})();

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

// The choices of a temporary exception: scroll them into view, and close them with Escape or a click elsewhere.
document.addEventListener("toggle", function (event) {
  if (event.target.matches && event.target.matches("details.temporary[open]")) {
    event.target.querySelector("div").scrollIntoView({ block: "nearest" });
  }
}, true);
document.addEventListener("click", function (event) {
  var open = document.querySelector("details.temporary[open]");
  if (open && !open.contains(event.target)) {
    open.open = false;
  }
});
document.addEventListener("keydown", function (event) {
  var open = event.key === "Escape" && document.querySelector("details.temporary[open]");
  if (open) {
    open.open = false;
    open.querySelector("summary").focus();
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

// New exception: the suggested effect follows the checkboxes (Skip with Parameter, Value, Rule or Place, Allow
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
  if (target.name === "fields" || target.name === "cond_paramLocation") {
    var named = form.querySelector('input[name="fields"]:is([value="paramName"], [value="paramValue"], [value="protectionName"]):checked, input[name="cond_paramLocation"]:checked');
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

// The form of a site, and that of a file of nginx: it says "Unsaved changes" as soon as a field differs from what the
// page came with, also when the server sent it back, and leaving the page then brings the question of the browser.
(function () {
  var form = document.querySelector("form[data-guard]");
  if (!form) {
    return;
  }
  var sign = form.querySelector("[data-unsaved]"), came = sign && !sign.hidden, sent = false;
  function open() {
    return came || Array.from(form.elements).some(fieldDiffers);
  }
  function tell() {
    if (sign) {
      sign.hidden = !open();
    }
  }
  // the word about https:// stands there only for an address with https://
  var upstream = form.elements.upstream, word = form.querySelector('[data-when="https"]');
  function https() {
    if (upstream && word) {
      word.hidden = !/^\s*https:/i.test(upstream.value);
    }
  }
  // A field is described by the explanations that show with its choice: one that is hidden would be read out too.
  function describe() {
    form.querySelectorAll("[data-maybe]").forEach(function (field) {
      var maybe = field.dataset.maybe.split(" ");
      var ids = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (id) {
        return id && maybe.indexOf(id) < 0;
      });
      maybe.forEach(function (id) {
        var word = document.getElementById(id);
        if (word && !word.hidden && getComputedStyle(word).display !== "none") {
          ids.push(id);
        }
      });
      if (ids.length) {
        field.setAttribute("aria-describedby", ids.join(" "));
      } else {
        field.removeAttribute("aria-describedby");
      }
    });
  }
  function look() {
    tell();
    https();
    describe();
  }
  form.addEventListener("input", look);
  // after the handlers of the document: one of them unticks the other choices of who may open the site
  form.addEventListener("change", function () { setTimeout(look, 0); });
  form.addEventListener("submit", function (event) { sent = !event.defaultPrevented; });
  window.addEventListener("pageshow", function () { // a browser may have put back what was entered before
    sent = false;
    look();
  });
  window.addEventListener("beforeunload", function (event) {
    if (!sent && open()) {
      event.preventDefault();
    }
  });
  look();
})();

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

// A field for countries keeps the codes, as the policy has them. Beside it: a search by name or code, and what is
// chosen, with its flag. Without scripts the codes are typed.
(function () {
  var known = null;
  var number = 0;
  function make(name, attributes, words) {
    var element = document.createElement(name);
    Object.keys(attributes).forEach(function (key) {
      element.setAttribute(key, attributes[key]);
    });
    element.textContent = words || "";
    return element;
  }
  function flag(country) {
    return country
      ? make("img", { class: "flag", src: country.flag, alt: "", width: "20", height: "15" })
      : make("span", { class: "flag none", "aria-hidden": "true" }, "?");
  }
  function plain(text) {
    return text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
  }
  function build(field, countries) {
    var lines = field.tagName === "TEXTAREA";
    var id = "countries-" + (number += 1);
    var box = make("div", { class: "picker" });
    var chosen = make("div", { class: "picked" });
    var search = make("input", {
      type: "text", role: "combobox", "aria-expanded": "false", "aria-autocomplete": "list", "aria-controls": id,
      "aria-label": "Add a country by name or code", placeholder: "Add a country by name or code", autocomplete: "off"
    });
    var list = make("ul", { role: "listbox", id: id, "aria-label": "Countries" });
    var at = 0;
    list.hidden = true;
    function codes() {
      return field.value.split(/[\s,;]+/).filter(Boolean);
    }
    function put(all) {
      field.value = all.join(lines ? "\n" : " ");
      field.dispatchEvent(new Event("input", { bubbles: true }));
      field.dispatchEvent(new Event("change", { bubbles: true }));
    }
    function show() {
      chosen.textContent = "";
      codes().forEach(function (code) {
        var country = countries.find(function (one) { return one.code === code.toUpperCase(); });
        var name = country ? country.name : "Unknown country " + code;
        var chip = make("button", { type: "button", class: "chip", "aria-label": "Remove " + name });
        chip.append(flag(country), make("span", {}, country ? name + " (" + country.code + ")" : name), make("span", { "aria-hidden": "true" }, "×"));
        chip.addEventListener("click", function () {
          put(codes().filter(function (other) { return other !== code; }));
          search.focus();
        });
        chosen.append(chip);
      });
    }
    function close() {
      list.hidden = true;
      search.setAttribute("aria-expanded", "false");
      search.removeAttribute("aria-activedescendant");
    }
    function mark(to) {
      var options = list.children;
      at = (to + options.length) % options.length;
      Array.prototype.forEach.call(options, function (option, index) {
        option.setAttribute("aria-selected", String(index === at));
      });
      search.setAttribute("aria-activedescendant", options[at].id);
      options[at].scrollIntoView({ block: "nearest" });
    }
    function take(country) {
      put(codes().concat(country.code));
      search.value = "";
      close();
      search.focus();
    }
    function look() {
      var text = plain(search.value.trim());
      var has = codes().map(function (code) { return code.toUpperCase(); });
      var found = text ? countries.filter(function (one) {
        return !has.includes(one.code) && (one.code.toLowerCase() === text || plain(one.name).includes(text));
      }) : [];
      function rank(one) {
        return one.code.toLowerCase() === text ? 0 : plain(one.name).startsWith(text) ? 1 : 2;
      }
      found.sort(function (a, b) { return rank(a) - rank(b); }); // the order of the names stays within a rank
      list.textContent = "";
      found.slice(0, 8).forEach(function (one, index) {
        var option = make("li", { role: "option", id: id + "-" + index });
        option.append(flag(one), make("span", {}, one.name), make("code", {}, one.code));
        option.addEventListener("pointerdown", function (event) {
          event.preventDefault(); // the field keeps the focus
          take(one);
        });
        option.country = one;
        list.append(option);
      });
      if (list.children.length) {
        list.hidden = false;
        search.setAttribute("aria-expanded", "true");
        mark(0);
      } else {
        close();
      }
    }
    search.addEventListener("input", function (event) {
      event.stopPropagation(); // the search is no part of the form
      look();
    });
    search.addEventListener("change", function (event) { event.stopPropagation(); });
    search.addEventListener("blur", close);
    search.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault(); // it must not send the form
        if (!list.hidden) {
          take(list.children[at].country);
        }
      } else if (event.key === "Escape") {
        close();
      } else if (!list.hidden && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
        event.preventDefault();
        mark(at + (event.key === "ArrowDown" ? 1 : -1));
      }
    });
    field.addEventListener("input", show);
    box.append(chosen, search, list);
    var place = field.closest("label") || field;
    var before = place.nextElementSibling;
    if (before && before.classList.contains("picked")) {
      before.remove(); // the same without scripts
    }
    place.after(box);
    show();
  }
  function start() {
    var fields = document.querySelectorAll("[data-countries]:not([data-countries='on'])");
    if (!fields.length) {
      return;
    }
    fields.forEach(function (field) { field.dataset.countries = "on"; });
    known = known || fetch("/_status/countries").then(function (answer) {
      return answer.ok ? answer.json() : Promise.reject(new Error(String(answer.status)));
    });
    known.then(function (countries) {
      fields.forEach(function (field) { build(field, countries); });
    }).catch(function () {
      known = null; // the codes can still be typed
    });
  }
  document.addEventListener("DOMContentLoaded", start);
  document.addEventListener("htmx:afterSwap", start);
})();

// The overview: the bars of a site are one picture, so the hour is known by the place of the pointer.
document.addEventListener("pointermove", function (event) {
  var bars = event.target.closest && event.target.closest("svg.hours");
  if (!bars) {
    return;
  }
  var box = bars.getBoundingClientRect(), list = bars.closest("[data-times]");
  var hour = Math.max(0, Math.min(23, Math.floor(((event.clientX - box.left) / box.width) * 24)));
  var times = list.dataset.times.split(" "), state = bars.dataset.h[hour];
  var word = list.dataset.words.split("|").filter(function (w) { return w[0] === state; })[0].slice(1);
  var tip = bars.closest("[data-site]").dataset.site + "\n" + times[hour] + " - " + times[hour + 1] + ": " + word;
  if (bars.dataset.tip !== tip) {
    bars.dataset.tip = tip;
    bars.dispatchEvent(new PointerEvent("pointerover", { bubbles: true }));
  }
});

// What is folded out is kept in a cookie, so that the page comes that way and nothing moves while it loads.
function keepFold(name, isOpen) {
  document.cookie = name + "=" + (isOpen ? "open" : "closed") + "; path=/; max-age=31536000; samesite=strict" +
    (location.protocol === "https:" ? "; secure" : "");
}
document.addEventListener("toggle", function (event) {
  if (event.target.id === "sites-fold") {
    keepFold("oas_sites", event.target.open);
  }
}, true);
// The pages below an entry of the menu: only what somebody chose counts, not that they are open by themselves there.
document.addEventListener("click", function (event) {
  var summary = event.target.closest && event.target.closest(".side .pages > summary");
  if (summary) {
    keepFold("oas_menu", !summary.parentElement.open);
  }
});

// An open overview is written anew each minute, but not under the hands of somebody who reads a help text or goes
// through it with the keyboard.
document.addEventListener("htmx:beforeRequest", function (event) {
  var overview = event.target;
  if (overview.id === "overview" && (document.hidden || overview.querySelector(".help[open], :focus-visible"))) {
    event.preventDefault();
  }
});
