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

export function renderDecisionButtons(safeTaskId) {
  return `<button type="button" class="approve" data-action="decide" data-task-id="${safeTaskId}" data-decision="APPROVE">核准</button>
    <button type="button" class="reject" data-action="decide" data-task-id="${safeTaskId}" data-decision="REJECT">拒絕</button>
    <button type="button" class="info" data-action="decide" data-task-id="${safeTaskId}" data-decision="REQUEST_INFO">要求補件</button>`;
}
