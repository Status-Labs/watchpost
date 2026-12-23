// Site-wide behavior: copy buttons, prompt tabs, link prefetching and the glue
// around htmx. Pages work without any of it.

const RESET_AFTER_MS = 2000;
const HOVER_MS = 65;

/** @param {ParentNode} root */
function enhance(root) {
  for (const button of root.querySelectorAll("button[data-copy-target][hidden]")) {
    // The label changes after a copy, so it's announced.
    const label = document.createElement("span");
    label.setAttribute("aria-live", "polite");
    label.append(...button.childNodes);
    button.append(label);
    button.hidden = false;
  }
  for (const tabs of root.querySelectorAll("[data-tabs]")) setUpTabs(tabs);
}

// Copy buttons: <button type="button" hidden data-copy-target="ELEMENT_ID">.

/** @param {HTMLElement} button */
async function copyFrom(button) {
  const target = document.getElementById(button.dataset.copyTarget);
  if (!target) return;
  const text = target instanceof HTMLInputElement ? target.value : target.textContent;
  const copied = (await copyWithClipboardApi(text)) || copyWithSelection(text, button);
  const label = button.firstElementChild;
  button.dataset.label ??= label.textContent;
  label.textContent = copied ? "Copied" : "Select and copy";
  clearTimeout(resets.get(button));
  resets.set(button, setTimeout(() => (label.textContent = button.dataset.label), RESET_AFTER_MS));
}

/** @type {WeakMap<Element, number>} */
const resets = new WeakMap();

async function copyWithClipboardApi(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Blocked by permissions or an insecure context.
    return false;
  }
}

// Older fallback for browsers that block the Clipboard API.
function copyWithSelection(text, button) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.readOnly = true;
  textarea.className = "fixed top-0 opacity-0";
  document.body.append(textarea);
  textarea.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    textarea.remove();
    button.focus();
  }
}

// Tabs follow the ARIA pattern: arrow keys, Home and End move between them.

/** @param {Element} root */
function setUpTabs(root) {
  const tabs = [...root.querySelectorAll('[role="tab"]')];
  const select = (selected) => {
    for (const tab of tabs) {
      const on = tab === selected;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).classList.toggle("hidden", !on);
    }
  };
  for (const [i, tab] of tabs.entries()) {
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", (event) => {
      const moves = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 };
      if (!(event.key in moves)) return;
      event.preventDefault();
      const next = tabs[(moves[event.key] + tabs.length) % tabs.length];
      select(next);
      next.focus();
    });
  }
}

document.addEventListener("click", (event) => {
  const button = event.target.closest?.("button[data-copy-target]");
  if (button) copyFrom(button);
});
document.addEventListener("focusin", (event) => {
  if (event.target.matches("input[data-select-on-focus]")) event.target.select();
});

// Fetch a page once the pointer rests on its link, or as a tap starts.

const prefetched = new Set([location.pathname + location.search]);
const PAGES = /^\/($|vulns(\/[^/]+)?$|check$|rss$|docs$)/;
let hover;

/** @param {Event} event */
function linkToPrefetch(event) {
  const link = event.target.closest?.("a[href]");
  if (!link || link.origin !== location.origin || navigator.connection?.saveData) return null;
  if (!PAGES.test(link.pathname) || link.pathname.endsWith(".md")) return null;
  const url = link.pathname + link.search;
  return prefetched.has(url) ? null : url;
}

function prefetch(url) {
  prefetched.add(url);
  const link = document.createElement("link");
  link.rel = "prefetch";
  link.href = url;
  document.head.append(link);
}

document.addEventListener("mouseover", (event) => {
  clearTimeout(hover);
  const url = linkToPrefetch(event);
  if (url) hover = setTimeout(prefetch, HOVER_MS, url);
});
document.addEventListener(
  "touchstart",
  (event) => {
    const url = linkToPrefetch(event);
    if (url) prefetch(url);
  },
  { passive: true },
);

// htmx: say when results are loading, and when they couldn't be loaded.

const showError = (shown) => {
  const error = document.getElementById("results-error");
  if (error) error.hidden = !shown;
};
document.addEventListener("htmx:beforeRequest", (event) => event.detail.target.setAttribute("aria-busy", "true"));
document.addEventListener("htmx:afterRequest", (event) => {
  event.detail.target.removeAttribute("aria-busy");
  if (event.detail.successful) showError(false);
});
document.addEventListener("htmx:responseError", () => showError(true));
document.addEventListener("htmx:sendError", () => showError(true));
document.addEventListener("htmx:load", (event) => enhance(event.detail.elt));

enhance(document);
