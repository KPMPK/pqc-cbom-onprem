/* PQC Sidebar navigation */
(function () {
  "use strict";

  var items = document.querySelectorAll(".nav-item[data-nav]");
  var panels = document.querySelectorAll("[data-panel]");
  var crumb = document.getElementById("crumb");
  var rail = document.getElementById("app-rail");
  var menuToggle = document.getElementById("mobile-menu-toggle");
  var menuBackdrop = document.getElementById("mobile-menu-backdrop");
  var current = "scan";

  function setMobileMenu(open) {
    if (!rail || !menuToggle || !menuBackdrop) return;
    rail.classList.toggle("mobile-open", open);
    menuToggle.setAttribute("aria-expanded", open ? "true" : "false");
    menuBackdrop.hidden = !open;
  }

  if (menuToggle) {
    menuToggle.addEventListener("click", function () {
      setMobileMenu(!rail.classList.contains("mobile-open"));
    });
  }
  if (menuBackdrop) {
    menuBackdrop.addEventListener("click", function () { setMobileMenu(false); });
  }
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") setMobileMenu(false);
  });

  function show(view) {
    if (view === "recon") view = "scan";
    current = view;
    var mode = document.querySelector(".chip-safe");
    if (mode && mode.lastChild) mode.lastChild.textContent = view === "guide"
      ? "Interactive walkthrough"
      : "Safe mode · read-only";
    for (var i = 0; i < panels.length; i++) {
      panels[i].hidden = panels[i].getAttribute("data-panel") !== view;
    }
    for (var j = 0; j < items.length; j++) {
      var on = items[j].getAttribute("data-nav") === view;
      items[j].classList.toggle("active", on);
      items[j].setAttribute("aria-current", on ? "page" : "false");
    }
    if (crumb) {
      var sub = view === "history"
        ? "Crypto Assessment · Asset Inventory"
        : (view === "guide"
          ? "Presentation · How It Works"
          : "Crypto Assessment · Generate CBOM");
      crumb.innerHTML = "<b>Cryptographic Bill of Materials (CBOM) Generator</b><span class=\"topbar-subcrumb\">" + sub + "</span>";
    }
    try {
      document.dispatchEvent(new CustomEvent("wss:navchange", { detail: { view: view } }));
    } catch (e) {}
    window.scrollTo({top: 0, behavior: "smooth"});
  }

  window.navigateToPanel = show;

  for (var k = 0; k < items.length; k++) {
    items[k].addEventListener("click", function (event) {
      var view = event.currentTarget.getAttribute("data-nav");
      show(view);
      try {
        sessionStorage.setItem("pqc_active_nav_" + window.location.pathname, view);
      } catch (e) {}
      setMobileMenu(false);
    });
  }

  // Mirror the history count into the sidebar badge.
  var meta = document.getElementById("history-meta");
  var badge = document.getElementById("nav-history-count");
  if (meta && badge) {
    new MutationObserver(function () {
      var found = (meta.textContent || "").match(/\d+/);
      badge.textContent = found ? found[0] : "";
    }).observe(meta, {childList: true, characterData: true, subtree: true});
  }

  // Initials for the sidebar avatar, from whatever app.js puts in #user-state.
  var state = document.getElementById("user-state");
  var avatar = document.getElementById("user-avatar");
  if (state && avatar) {
    new MutationObserver(function () {
      var mail = (state.textContent || "").match(/[\w.+-]+@[\w.-]+/);
      avatar.textContent = mail
        ? mail[0].slice(0, 2).toUpperCase()
        : (document.body.classList.contains("standalone-mode") ? "OP" : "–");
    }).observe(state, {childList: true, characterData: true, subtree: true});
  }

  var defaultView = "scan";
  try {
    var savedView = sessionStorage.getItem("pqc_active_nav_" + window.location.pathname);
    if (savedView && document.querySelector('.nav-item[data-nav="' + savedView + '"]')) {
      defaultView = savedView;
    } else {
      var defaultActive = document.querySelector(".nav-item.active");
      if (defaultActive && defaultActive.hasAttribute("data-nav")) {
        defaultView = defaultActive.getAttribute("data-nav");
      }
    }
  } catch (e) {
    var defaultActive = document.querySelector(".nav-item.active");
    if (defaultActive && defaultActive.hasAttribute("data-nav")) {
      defaultView = defaultActive.getAttribute("data-nav");
    }
  }
  show(defaultView);
})();

