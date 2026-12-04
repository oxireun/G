// Secure Guard Anti-DevTools, Anti-Inspect, and Console Protection Module

export function initAntiDevTools() {
  if (typeof window === "undefined") return;

  // 1. Disable Right-Click Context Menu (except inside inputs, textareas, code blocks, and editable areas)
  document.addEventListener("contextmenu", (e) => {
    const target = e.target as HTMLElement | null;
    if (
      target &&
      (target.closest("textarea, input, code, pre, [contenteditable='true']") ||
        target.isContentEditable)
    ) {
      return;
    }
    e.preventDefault();
    return false;
  }, { capture: true });

  // 2. Disable Keyboard Shortcuts (F12, Ctrl+Shift+I, Ctrl+Shift+J, Ctrl+Shift+C, Ctrl+U, Ctrl+S)
  document.addEventListener("keydown", (e) => {
    // F12
    if (e.key === "F12" || e.keyCode === 123) {
      e.preventDefault();
      e.stopPropagation();
      return false;
    }

    const isCtrlOrMeta = e.ctrlKey || e.metaKey;

    if (isCtrlOrMeta) {
      const k = e.key.toLowerCase();
      // Ctrl+Shift+I, Ctrl+Shift+J, Ctrl+Shift+C
      if (e.shiftKey && (k === "i" || k === "j" || k === "c")) {
        e.preventDefault();
        e.stopPropagation();
        return false;
      }
      // Ctrl+U (View Source), Ctrl+S (Save Page)
      if (k === "u" || k === "s") {
        e.preventDefault();
        e.stopPropagation();
        return false;
      }
    }
  }, { capture: true });

  // 3. Disarm and Neutralize Console in production
  try {
    localStorage.removeItem("auth_token");
    sessionStorage.removeItem("auth_token");
  } catch {}

  try {
    const noop = () => {};
    const methods: (keyof Console)[] = [
      "log", "debug", "info", "warn", "error", "table", "trace", "dir", "dirxml", "group", "groupCollapsed"
    ];
    for (const m of methods) {
      if (typeof window.console[m] === "function") {
        // @ts-ignore
        window.console[m] = noop;
      }
    }
  } catch (err) {
    // Ignore console rewrite errors
  }
}
