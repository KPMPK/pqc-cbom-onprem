let canScan = false;

const $ = (id) => document.getElementById(id);
const tr = (k) => (window.tr ? window.tr(k) : (window.WSSI18n ? window.WSSI18n.translate(k) : k));
const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[c]));

function formatDateTime(isoString) {
  if (!isoString) return "-";
  const isEn = window.WSSI18n && window.WSSI18n.getLanguage() === "en";
  try {
    return new Date(isoString).toLocaleString(isEn ? "en-US" : "th-TH");
  } catch (_) {
    return isoString;
  }
}

function syncLanguage() {
  if (window.WSSI18n && typeof window.WSSI18n.walk === "function") {
    window.WSSI18n.walk(document.body);
  }
}

window.addEventListener("beforeprint", syncLanguage);
window.addEventListener("afterprint", syncLanguage);
document.addEventListener("wss:languagechange", () => {
  if (typeof renderPqcReport === "function") renderPqcReport();
});

async function loadIdentity() {
  try {
    const response = await fetch("/api/me", {
      credentials: "same-origin",
      headers: {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Authentication failed");
    const isStandalone = Boolean(data.standalone);
    document.body.classList.toggle("standalone-mode", isStandalone);
    document.dispatchEvent(new CustomEvent("wss:modechange", { detail: { standalone: isStandalone } }));
    const signOutBtn = document.querySelector(".topbar-signout");
    if (signOutBtn) signOutBtn.hidden = isStandalone;
    if ($("user-state")) {
      $("user-state").textContent = isStandalone
        ? `${data.company || "On-Premise"} · Local Mode`
        : `${data.email} · ${data.status}`;
    }
    const avatarEl = $("user-avatar");
    if (avatarEl && isStandalone) {
      avatarEl.textContent = "OP";
    }
    const hasCompany = Boolean(data.company && data.company.trim());
    const requestSent = Boolean(data.approval_requested_at);
    canScan = data.status === "allowed" && hasCompany;
    document.body.classList.toggle("access-locked", !canScan);
    if ($("access-gate")) $("access-gate").classList.toggle("hidden", canScan);
    if ($("cbom-button")) $("cbom-button").disabled = !canScan;
    if ($("uri")) $("uri").disabled = !canScan;
    if ($("access-request-form")) {
      $("access-request-form").classList.toggle("hidden", hasCompany || data.status === "blocked");
    }
    if (hasCompany && $("company")) $("company").value = data.company;
    if (!canScan) {
      if ($("cbom-button")) $("cbom-button").disabled = true;
      if ($("uri")) $("uri").disabled = true;
      const message = data.status === "blocked"
        ? "This account has been suspended. Please contact the administrator."
        : !hasCompany
          ? "Please select your company or organization and click Request Access."
          : requestSent
            ? "Access request submitted. Waiting for administrator approval before starting Assessment."
            : "Please submit an access request.";
      if ($("access-message")) {
        $("access-message").textContent = message;
        $("access-message").classList.remove("hidden");
      }
    }
    if (!canScan && $("history-card")) $("history-card").classList.add("hidden");
  } catch (error) {
    document.body.classList.add("access-locked");
    if ($("access-gate")) $("access-gate").classList.remove("hidden");
    if ($("access-message")) $("access-message").textContent = "Google SSO session not found. Please sign in again.";
    if ($("user-state")) $("user-state").textContent = "Google SSO session not found";
    if ($("cbom-button")) $("cbom-button").disabled = true;
    if ($("uri")) $("uri").disabled = true;
    if ($("history-card")) $("history-card").classList.add("hidden");
  }
}

loadIdentity();

if ($("access-request-form")) {
  $("access-request-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("access-request-button");
    if (button) button.disabled = true;
    try {
      const response = await fetch("/api/access-request", {
        method: "POST",
        credentials: "same-origin",
        headers: {"Content-Type": "application/json", "Accept": "application/json", "X-Requested-With": "XMLHttpRequest"},
        body: JSON.stringify({company: $("company").value})
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      $("access-request-form").classList.add("hidden");
      if ($("access-message")) {
        $("access-message").textContent = data.status === "allowed"
          ? "Organization saved. You can now start Assessment."
          : "Access request submitted. Waiting for administrator approval.";
        $("access-message").classList.remove("hidden");
      }
      await loadIdentity();
    } catch (error) {
      if ($("access-message")) {
        $("access-message").textContent = error.message;
        $("access-message").classList.remove("hidden");
      }
    } finally {
      if (button) button.disabled = false;
    }
  });
}

