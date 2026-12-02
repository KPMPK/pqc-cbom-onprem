/* Theme switch shared by the assessment page, the admin console and the landing
   page.
   Loaded from <head> as an external file on purpose: the edge sends
   `script-src 'self'` with no unsafe-inline, so the usual inline snippet that
   avoids a flash of the wrong theme is blocked. A blocking <script src> in the
   head runs before the body is parsed, which gets the same result.
   Dark stays the default: only an explicit choice, remembered per browser,
   switches to light. */
(function () {
  "use strict";

  var STORAGE_KEY = "wss-theme-light";
  var root = document.documentElement;

  function storedTheme() {
    try {
      return localStorage.getItem(STORAGE_KEY);
    } catch (_) {
      return null; // private mode or site data blocked
    }
  }

  function remember(theme) {
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch (_) {
      /* the toggle still works for this page view */
    }
  }

  function currentTheme() {
    return root.getAttribute("data-theme") === "light" ? "light" : "dark";
  }

  var isPqc = window.location.pathname.indexOf("/pqc") === 0 || window.location.hostname.indexOf("pqc.") === 0;

  function syncButtons(theme) {
    var isEn = isPqc || document.documentElement.lang === "en";
    var buttons = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < buttons.length; i++) {
      if (isEn) {
        buttons[i].textContent = theme === "light" ? "☀ Light mode" : "☾ Dark mode";
        buttons[i].setAttribute(
          "aria-label",
          theme === "light" ? "Switch to dark mode" : "Switch to light mode"
        );
      } else {
        buttons[i].textContent = theme === "light" ? "☀ Light mode" : "☾ Dark mode";
        buttons[i].setAttribute(
          "aria-label",
          theme === "light" ? "สลับไปโหมดมืด" : "สลับไปโหมดสว่าง"
        );
      }
      buttons[i].setAttribute("aria-pressed", theme === "light" ? "true" : "false");
    }
  }

  function apply(theme) {
    if (theme === "light") root.setAttribute("data-theme", "light");
    else root.removeAttribute("data-theme");
    syncButtons(theme);
  }

  function toggle() {
    var next = currentTheme() === "light" ? "dark" : "light";
    remember(next);
    apply(next);
  }

  // Head-time: set the attribute before the first paint. The buttons do not
  // exist yet, so syncButtons is a no-op here and runs again once they do.
  var saved = storedTheme();
  var initialTheme = saved === "dark" ? "dark" : "light";
  apply(initialTheme);

  document.addEventListener("DOMContentLoaded", function () {
    syncButtons(currentTheme());
    var buttons = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", toggle);
    }
  });
}());
