import React, { useRef } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useModalFocusTrap } from '../../utils/useModalFocusTrap';

export function ConfirmationDialog({
  isOpen,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'warning', // 'warning' | 'danger' | 'info'
  isBusy = false,
  onConfirm,
  onCancel,
  children = null,
}) {
  const dialogRef = useRef(null);
  const cancelBtnRef = useRef(null);

  useModalFocusTrap({
    isOpen,
    onClose: () => {
      if (!isBusy && onCancel) onCancel();
    },
    dialogRef,
    initialFocusRef: cancelBtnRef,
    disableEscape: isBusy,
  });

  if (!isOpen) return null;

  const confirmClass =
    variant === 'danger'
      ? 'bg-rose-600 hover:bg-rose-500 text-white'
      : variant === 'info'
        ? 'bg-cyan-600 hover:bg-cyan-500 text-white'
        : 'bg-amber-600 hover:bg-amber-500 text-white';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="relative w-full max-w-md rounded-xl bg-soc-surface border border-soc-border shadow-2xl p-5 space-y-4 focus:outline-none"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" aria-hidden="true" />
            <h3 id="confirm-dialog-title" className="text-sm font-semibold text-soc-textMain">{title}</h3>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={isBusy}
            aria-label="Close confirmation dialog"
            className="p-1 rounded text-soc-textMuted hover:text-soc-textMain hover:bg-soc-panel disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {description && (
          <p className="text-xs text-soc-textSecondary leading-relaxed">{description}</p>
        )}

        {children}

        <div className="pt-3 border-t border-soc-border flex items-center justify-end gap-2">
          <button
            ref={cancelBtnRef}
            type="button"
            onClick={onCancel}
            disabled={isBusy}
            className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-medium text-soc-textMain border border-soc-border disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={isBusy}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${confirmClass}`}
          >
            {isBusy ? 'Processing...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
