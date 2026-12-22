"use strict";

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy-target]");
  if (!button) return;

  const targetId = button.getAttribute("data-copy-target");
  const input = targetId ? document.getElementById(targetId) : null;
  if (!(input instanceof HTMLInputElement)) return;

  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(input.value);
    } else {
      input.focus();
      input.select();
      const copied = document.execCommand("copy");
      if (!copied) throw new Error("Clipboard access is unavailable.");
    }
    const previousText = button.textContent;
    button.textContent = "Copied";
    window.setTimeout(() => { button.textContent = previousText; }, 1400);
  } catch (_error) {
    input.focus();
    input.select();
    button.textContent = "Select and copy";
  }
});
