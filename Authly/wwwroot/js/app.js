// Theme (Auto / Light / Dark, kept in localStorage), language, mobile menu, password visibility, clipboard and toasts.
// Loaded in <head> so the page never flashes in the wrong theme.
(() => {
  const key = "theme";
  const root = document.documentElement;
  const wanted = () => {
    try { const v = localStorage.getItem(key); return v === "light" || v === "dark" ? v : undefined; } catch { return undefined; }
  };
  const apply = () => { const v = wanted(); if (v) root.dataset.theme = v; else delete root.dataset.theme; };
  apply();

  // Blazor may rewrite the attributes of <html> and drop data-theme.
  new MutationObserver(() => { if (root.dataset.theme !== wanted()) apply(); markTheme(); })
    .observe(root, { attributes: true, attributeFilter: ["data-theme"] });

  function markTheme() {
    document.querySelectorAll("[data-theme-choice]").forEach(b =>
      b.setAttribute("aria-pressed", String(b.dataset.themeChoice === (wanted() ?? "auto"))));
  }

  function setMenu(open) {
    document.querySelector(".layout")?.classList.toggle("menu-open", open);
    document.querySelector("[data-menu-toggle]")?.setAttribute("aria-expanded", String(open));
  }

  document.addEventListener("click", e => {
    const theme = e.target.closest("[data-theme-choice]");
    if (theme) {
      try { localStorage.setItem(key, theme.dataset.themeChoice); } catch { /* private mode */ }
      apply();
      markTheme();
      return;
    }

    const culture = e.target.closest("[data-culture]")?.dataset.culture;
    if (culture) {
      document.cookie = `.AspNetCore.Culture=c=${culture}|uic=${culture}; path=/; max-age=31536000; samesite=lax`;
      location.reload();
      return;
    }

    const password = e.target.closest("[data-password-toggle]");
    if (password) {
      const input = document.getElementById(password.dataset.passwordToggle);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      password.setAttribute("aria-pressed", String(show));
      return;
    }

    const toggle = e.target.closest("[data-menu-toggle]");
    if (toggle) setMenu(toggle.getAttribute("aria-expanded") !== "true");
    else if (e.target.closest(".menu-backdrop, .sidebar a")) setMenu(false);
  });
  document.addEventListener("keydown", e => { if (e.key === "Escape") setMenu(false); });

  window.authlyUi = { markTheme };

  window.clipboardHelper = {
    async copyText(text) {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
          return true;
        }
        // Plain http: the text area must be inside an open dialog, everything outside it is inert.
        const area = document.createElement("textarea");
        area.value = text;
        area.className = "sr-only";
        ([...document.querySelectorAll("dialog[open]")].at(-1) ?? document.body).append(area);
        area.select();
        const copied = document.execCommand("copy");
        area.remove();
        return copied;
      } catch (error) {
        console.error("Failed to copy text", error);
        return false;
      }
    }
  };

  const toastIcons = { success: "circle-check", error: "circle-alert", warning: "triangle-alert", info: "info" };

  function toast(type, message, title, duration) {
    let stack = document.getElementById("toasts");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toasts";
      stack.popover = "manual";
      stack.setAttribute("aria-live", "polite");
      document.body.append(stack);
    }
    // Opening the popover again puts it above a dialog opened in the meantime.
    if (stack.matches(":popover-open")) stack.hidePopover();
    stack.showPopover();

    const item = document.createElement("div");
    item.className = `toast ${type}`;
    if (type === "error") item.setAttribute("role", "alert");
    item.innerHTML = `<svg class="icon" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><use href="icons.svg#${toastIcons[type]}"/></svg>`;
    const text = document.createElement("span");
    text.textContent = title ? `${title}: ${message}` : message;
    item.append(text);
    item.addEventListener("click", close);
    stack.append(item);
    setTimeout(close, duration);

    function close() {
      item.remove();
      if (!stack.childElementCount && stack.matches(":popover-open")) stack.hidePopover();
    }
  }

  const show = (type, duration) => (message, title, time) => toast(type, message, title, time || duration);
  window.toastHelper = {
    success: show("success", 4000), error: show("error", 6000), warning: show("warning", 5000), info: show("info", 4000)
  };
})();
