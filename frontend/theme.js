(() => {
  const button = document.getElementById("themeToggle");
  const label = button.querySelector("span");
  const modes = ["system", "light", "dark"];
  const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
  const storageKey = "dx-theme";
  let mode = "system";

  try {
    const saved = window.localStorage.getItem(storageKey);
    if (modes.includes(saved)) mode = saved;
  } catch {
    // Theme changes still work for this tab when storage is unavailable.
  }

  function nextMode() {
    return modes[(modes.indexOf(mode) + 1) % modes.length];
  }

  function render() {
    const systemColor = systemTheme.matches ? "dark" : "light";
    document.documentElement.dataset.theme = mode === "system" ? systemColor : mode;
    label.textContent = "Theme: " + mode;
    const description = "Theme: " + mode + ". Switch to " + nextMode() + " theme";
    button.title = description;
    button.setAttribute("aria-label", description);
  }

  button.addEventListener("click", () => {
    mode = nextMode();
    render();
    try {
      window.localStorage.setItem(storageKey, mode);
    } catch {
      // Keep the in-memory preference for this tab.
    }
  });
  systemTheme.addEventListener("change", () => {
    if (mode === "system") render();
  });
  render();
})();
