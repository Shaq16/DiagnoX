const { strict: assert } = require("node:assert");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const script = readFileSync(path.join(__dirname, "../frontend/theme.js"), "utf8");

function openPage(storage, prefersDark = false) {
  const label = {};
  const root = { dataset: {} };
  const button = new EventTarget();
  button.querySelector = () => label;
  button.setAttribute = (name, value) => { button[name] = value; };
  const media = new EventTarget();
  media.matches = prefersDark;
  runInNewContext(script, {
    document: { documentElement: root, getElementById: () => button },
    window: { localStorage: storage, matchMedia: () => media },
  });
  return { root, button, media, label };
}

test("an existing dark preference survives reload and can be changed to system", () => {
  const values = new Map([["dx-theme", "dark"]]);
  const storage = { getItem: key => values.get(key), setItem: (key, value) => values.set(key, value) };
  const page = openPage(storage);
  assert.equal(page.root.dataset.theme, "dark");
  assert.equal(openPage(storage).root.dataset.theme, "dark");
  page.button.dispatchEvent(new Event("click"));
  assert.equal(values.get("dx-theme"), "system");
  assert.equal(openPage(storage).root.dataset.theme, "light");
});

test("system mode follows OS changes and explicit light mode ignores them", () => {
  const page = openPage({ getItem: () => "unknown", setItem() {} });
  page.media.matches = true;
  page.media.dispatchEvent(new Event("change"));
  assert.equal(page.root.dataset.theme, "dark");
  page.button.dispatchEvent(new Event("click"));
  page.media.dispatchEvent(new Event("change"));
  assert.equal(page.root.dataset.theme, "light");
  assert.equal(page.button["aria-label"], "Theme: light. Switch to dark theme");
});

test("the control cycles through all modes when storage is blocked", () => {
  const blocked = () => { throw new Error("storage unavailable"); };
  const page = openPage({ getItem: blocked, setItem: blocked });
  for (const mode of ["light", "dark", "system"]) {
    page.button.dispatchEvent(new Event("click"));
    assert.equal(page.label.textContent, "Theme: " + mode);
  }
});
