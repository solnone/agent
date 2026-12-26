function isPointerOutsideDialog(event, dialog) {
  const rect = dialog.getBoundingClientRect();
  return (
    event.clientX < rect.left ||
    event.clientX > rect.right ||
    event.clientY < rect.top ||
    event.clientY > rect.bottom
  );
}

/**
 * Wires cancel button, `close` cleanup, and `closedby="any"` backdrop-click fallback
 * on a `<dialog>` element.
 */
export function initModalDialog(dialog, { cancelBtn = null, onClose = null } = {}) {
  if (!dialog) return;

  cancelBtn?.addEventListener("click", () => {
    dialog.close("cancel");
  });

  if (typeof onClose === "function") {
    dialog.addEventListener("close", onClose);
  }

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (event) => {
      pressedOutside = isPointerOutsideDialog(event, dialog);
    });
    dialog.addEventListener("pointerup", (event) => {
      if (pressedOutside && isPointerOutsideDialog(event, dialog)) {
        dialog.close("backdrop");
      }
      pressedOutside = false;
    });
  }
}

export function closeModalDialog(dialog, onReset) {
  if (dialog?.open) {
    dialog.close("cancel");
  } else if (typeof onReset === "function") {
    onReset();
  }
}
