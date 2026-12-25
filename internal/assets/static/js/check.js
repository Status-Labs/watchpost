// The /check page. Files are parsed here, in the browser: only the package names
// and versions are sent to /api/check.

import { dedupePackages, formatForFile, sniffFormat } from "./lockfiles.js";

/** @typedef {import("./lockfiles.js").ParsedPackage} ParsedPackage */

const BATCH = 5_000;
const MAX_FILE_BYTES = 20_000_000;

const SEVERITY_DOTS = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
};

const byId = (id) => document.getElementById(id);
const dropzone = byId("dropzone");
const files = byId("files");
const paste = byId("paste");
const addButton = byId("add");
const problem = byId("problem");
const sourceList = byId("source-list");
const checkButton = byId("check");
const outcome = byId("outcome");

/** @type {{ label: string, packages: ParsedPackage[] }[]} */
let sources = [];
/** @type {ParsedPackage[]} */
let packages = [];
// Counts changes to the sources, so results for an older list are dropped.
let revision = 0;

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/** Clones a template and fills it with text, never HTML. */
function fromTemplate(id) {
  return byId(id).content.firstElementChild.cloneNode(true);
}

function element(tag, className, text) {
  const el = document.createElement(tag);
  el.className = className;
  el.textContent = text;
  return el;
}

function showProblem(message) {
  problem.textContent = message;
  problem.hidden = !message;
}

function setSources(next) {
  sources = next;
  revision++;
  packages = dedupePackages(sources.flatMap((s) => s.packages));
  outcome.replaceChildren();
  byId("sources").hidden = sources.length === 0;
  checkButton.textContent = `Check ${plural(packages.length, "package", "packages")}`;
  sourceList.replaceChildren(
    ...sources.map((source) => {
      const item = fromTemplate("source-template");
      item.querySelector("[data-label]").textContent = source.label;
      item.querySelector("[data-count]").textContent = `· ${plural(source.packages.length, "package", "packages")}`;
      const remove = item.querySelector("button");
      remove.setAttribute("aria-label", `Remove ${source.label}`);
      remove.addEventListener("click", () => {
        setSources(sources.filter((s) => s !== source));
        (sourceList.querySelector("button") ?? files).focus();
      });
      return item;
    }),
  );
}

function add(label, list) {
  if (list.length === 0) {
    outcome.replaceChildren();
    showProblem(`No packages with exact versions found in ${label}.`);
    return;
  }
  showProblem("");
  setSources([...sources, { label, packages: list }]);
}

/** @param {FileList} list */
async function addFiles(list) {
  for (const file of [...list]) {
    const format = formatForFile(file.name);
    if (!format) {
      showProblem(
        file.name === "package.json"
          ? "package.json only has version ranges. Drop package-lock.json, pnpm-lock.yaml or yarn.lock instead."
          : `${file.name} isn't a supported lockfile.`,
      );
      continue;
    }
    if (file.size > MAX_FILE_BYTES) {
      showProblem(`${file.name} is too large.`);
      continue;
    }
    try {
      add(file.name, format.parse(await file.text()));
    } catch {
      showProblem(`Couldn't read ${file.name}. Is it a valid ${format.label}?`);
    }
  }
}

function addPasted() {
  const format = sniffFormat(paste.value);
  try {
    add(format.id === "list" ? "pasted list" : `pasted ${format.label}`, format.parse(paste.value));
    paste.value = "";
    addButton.disabled = true;
    // The button that had focus is disabled now.
    (sources.length ? checkButton : paste).focus();
  } catch {
    showProblem(`Couldn't read the pasted text as ${format.label}.`);
  }
}

async function check() {
  const started = revision;
  const checking = packages;
  checkButton.disabled = true;
  checkButton.textContent = "Checking…";
  showProblem("");
  try {
    const merged = { checked: 0, results: [], skipped: 0 };
    for (let i = 0; i < checking.length; i += BATCH) {
      const res = await fetch("/api/check", {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ packages: checking.slice(i, i + BATCH) }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) throw new Error(data?.error ?? "The check failed. Try again in a minute.");
      merged.checked += data.checked;
      merged.results.push(...data.results);
      merged.skipped += data.rejected.length;
    }
    if (started === revision) showOutcome(merged);
  } catch (error) {
    if (started === revision) {
      // fetch reports a lost connection as a TypeError, in the browser's own words.
      showProblem(error instanceof TypeError ? "Couldn't reach the server. Check your connection and try again." : error.message);
    }
  } finally {
    checkButton.disabled = false;
    checkButton.textContent = `Check ${plural(packages.length, "package", "packages")}`;
  }
}

function showOutcome({ checked, results, skipped }) {
  const scope = plural(checked, "package", "packages");
  const title = results.length
    ? `${plural(results.length, "known vulnerability", "known vulnerabilities")} in ${scope}`
    : `No known vulnerabilities in ${scope}`;
  const parts = [element("h2", "text-lg font-semibold", title)];
  if (skipped > 0) {
    const entries = plural(skipped, "entry", "entries");
    parts.push(element("p", "text-xs text-muted", `Skipped ${entries} that didn't look like public package names and versions.`));
  }
  if (results.length > 0) {
    const list = element("ul", "divide-y divide-border border border-border bg-surface", "");
    list.append(...results.map(resultItem));
    parts.push(list);
  }
  outcome.replaceChildren(...parts);
}

// Advisory text is upstream data: shown as plain text.
function resultItem(result) {
  const item = fromTemplate("result-template");
  const level = result.severity ?? "unknown";
  const [dot, label] = item.querySelector("[data-severity]").children;
  dot.classList.add(SEVERITY_DOTS[level] ?? "bg-severity-unknown");
  label.textContent = level;
  item.querySelector("[data-package]").textContent = `${result.ecosystem}/${result.package}@${result.version}`;
  const summary = item.querySelector("[data-summary]");
  if (result.summary) summary.textContent = result.summary;
  else summary.remove();
  const link = item.querySelector("a");
  link.textContent = result.id;
  if (/^https?:\/\//.test(result.url)) link.href = result.url;
  item.querySelector("[data-ids]").append(
    ...result.aliases.map((alias) => element("span", "text-muted", alias)),
    element("span", "", result.fixed_versions.length ? `Fixed in ${result.fixed_versions.join(", ")}` : "No fix listed"),
  );
  return item;
}

files.addEventListener("change", async () => {
  await addFiles(files.files);
  // So choosing the same file again counts as a change.
  files.value = "";
});
paste.addEventListener("input", () => (addButton.disabled = !paste.value.trim()));
addButton.addEventListener("click", addPasted);
checkButton.addEventListener("click", check);

// A file dropped beside the target would replace the page, so the whole page takes drops.
const hasFiles = (event) => event.dataTransfer.types.includes("Files");
document.addEventListener("dragover", (event) => {
  if (!hasFiles(event)) return;
  event.preventDefault();
  dropzone.toggleAttribute("data-dragging", dropzone.contains(event.target));
});
document.addEventListener("dragleave", (event) => {
  if (!event.relatedTarget) dropzone.removeAttribute("data-dragging");
});
document.addEventListener("drop", (event) => {
  if (!hasFiles(event)) return;
  event.preventDefault();
  dropzone.removeAttribute("data-dragging");
  addFiles(event.dataTransfer.files);
});
