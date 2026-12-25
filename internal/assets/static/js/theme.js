// The Dark / Light theme, saved in this browser. Loaded as a blocking script so the
// page is never painted in the wrong one. Without it, pages are dark.

(() => {
  const root = document.documentElement;

  const saved = () => {
    try {
      return localStorage.getItem("theme") === "light" ? "light" : "dark";
    } catch {
      // Storage is blocked.
      return "dark";
    }
  };

  /** @param {string} theme */
  function apply(theme) {
    if (theme === "light") root.dataset.theme = "light";
    else delete root.dataset.theme;
    // The browser's own bars match the page.
    const background = getComputedStyle(root).getPropertyValue("--background").trim();
    if (background) document.querySelector('meta[name="theme-color"]').content = background;
    for (const input of document.querySelectorAll('input[name="theme"]')) input.checked = input.value === theme;
  }

  apply(saved());
  // The picker is in the footer, which isn't there yet.
  document.addEventListener("DOMContentLoaded", () => apply(root.dataset.theme ?? "dark"));
  document.addEventListener("change", (event) => {
    if (event.target.name !== "theme") return;
    apply(event.target.value);
    try {
      localStorage.setItem("theme", event.target.value);
    } catch {
      // Storage is blocked: the choice lasts until the next page.
    }
  });
  // Keep other tabs, and pages restored by the back button, in step.
  addEventListener("storage", () => apply(saved()));
  addEventListener("pageshow", (event) => {
    if (event.persisted) apply(saved());
  });
})();
