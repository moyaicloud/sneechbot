// sneechbot dashboard: chart tooltips and a gentle auto-refresh.
// Everything is read from data attributes and written with textContent, so
// nothing here ever interprets page data as HTML.
(function () {
  "use strict";

  var tip = null;

  function hideTip() {
    if (tip) tip.hidden = true;
  }

  // data-tip-head: heading; data-tip-rows: "name:value:slot;name:value:slot"
  function showTip(mark, x, y) {
    tip = tip || document.getElementById("tooltip");
    if (!tip) return;
    while (tip.firstChild) tip.removeChild(tip.firstChild);

    var head = document.createElement("div");
    head.className = "tt-head";
    head.textContent = mark.getAttribute("data-tip-head") || "";
    tip.appendChild(head);

    (mark.getAttribute("data-tip-rows") || "").split(";").forEach(function (row) {
      if (!row) return;
      var parts = row.split(":");
      var line = document.createElement("div");
      line.className = "tt-row";
      var key = document.createElement("span");
      key.className = "key s" + (parts[2] || "");
      var value = document.createElement("strong");
      value.textContent = Number(parts[1] || 0).toLocaleString();
      var name = document.createElement("span");
      name.textContent = parts[0] || "";
      line.appendChild(key);
      line.appendChild(value);
      line.appendChild(name);
      tip.appendChild(line);
    });

    tip.hidden = false;
    var r = tip.getBoundingClientRect();
    var left = x + 14;
    var top = y - r.height - 10;
    if (left + r.width > window.innerWidth - 8) left = x - r.width - 14;
    if (top < 8) top = y + 16;
    tip.style.left = Math.max(8, left) + "px";
    tip.style.top = top + "px";
  }

  function markOf(el) {
    return el && el.closest ? el.closest(".mark") : null;
  }

  document.addEventListener("pointermove", function (e) {
    var m = markOf(e.target);
    if (m) showTip(m, e.clientX, e.clientY);
    else hideTip();
  });
  document.addEventListener("pointerleave", hideTip);
  document.addEventListener("focusin", function (e) {
    var m = markOf(e.target);
    if (!m) return hideTip();
    var r = m.getBoundingClientRect();
    showTip(m, r.left + r.width / 2, r.top + 20);
  });
  document.addEventListener("focusout", hideTip);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") hideTip();
  });

  // Auto-refresh swaps in a fresh <main> instead of reloading, so the page
  // keeps its scroll position and open table views and never flashes.
  var seconds = parseInt(document.body.getAttribute("data-refresh") || "0", 10);
  if (!seconds || seconds < 5 || !window.fetch || !window.DOMParser) return;

  // Something typed into an action form is kept: no refresh until it is
  // sent or cleared.
  function typed() {
    var inputs = document.querySelectorAll("input.action-text");
    for (var i = 0; i < inputs.length; i++) if (inputs[i].value) return true;
    return false;
  }

  function busy() {
    var a = document.activeElement;
    return document.hidden || (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) || (tip && !tip.hidden) || typed();
  }

  function refresh() {
    if (busy()) return schedule();
    var main = document.getElementById("main");
    fetch(window.location.href, { credentials: "same-origin", headers: { "X-Requested-With": "refresh" } })
      .then(function (res) {
        if (!res.ok) throw new Error(res.status);
        return res.text();
      })
      .then(function (html) {
        var doc = new DOMParser().parseFromString(html, "text/html");
        var fresh = doc.getElementById("main");
        if (!fresh || !main) return;
        var open = [];
        main.querySelectorAll("details[open][id]").forEach(function (d) { open.push(d.id); });
        main.replaceWith(document.importNode(fresh, true));
        open.forEach(function (id) {
          var d = document.getElementById(id);
          if (d) d.open = true;
        });
        var foot = doc.querySelector(".foot");
        var curFoot = document.querySelector(".foot");
        if (foot && curFoot) curFoot.replaceWith(document.importNode(foot, true));
      })
      .catch(function () { /* keep the current page; try again later */ })
      .then(schedule);
  }

  function schedule() {
    window.setTimeout(refresh, seconds * 1000);
  }
  schedule();
})();
