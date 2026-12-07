import { useEffect, useRef } from 'react';

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  '[href]',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"]):not([disabled])',
].join(', ');

function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== 'function') return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter((el) => {
    return el.offsetParent !== null || el === document.activeElement;
  });
}

/**
 * Accessible dialog focus management:
 * - Captures triggering element on open
 * - Moves initial focus inside the dialog (preferring initialFocusRef)
 * - Traps Tab / Shift+Tab within the dialog
 * - Supports Escape dismissal unless disabled
 * - Restores focus to the triggering element if still in DOM, or fallbackFocusRef otherwise
 */
export function useModalFocusTrap({
  isOpen,
  onClose,
  dialogRef,
  initialFocusRef = null,
  fallbackFocusRef = null,
  disableEscape = false,
}) {
  const previousFocusRef = useRef(null);
  const onCloseRef = useRef(onClose);
  const disableEscapeRef = useRef(disableEscape);

  useEffect(() => {
    onCloseRef.current = onClose;
    disableEscapeRef.current = disableEscape;
  }, [onClose, disableEscape]);

  useEffect(() => {
    if (!isOpen || typeof document === 'undefined') return undefined;

    previousFocusRef.current = document.activeElement;
    const fallbackEl = fallbackFocusRef?.current;

    const focusTimer = setTimeout(() => {
      const dialogEl = dialogRef?.current;
      if (!dialogEl) return;

      const preferred = initialFocusRef?.current;
      if (preferred && !preferred.disabled && typeof preferred.focus === 'function') {
        preferred.focus();
        return;
      }

      const focusables = getFocusableElements(dialogEl);
      if (focusables.length > 0) {
        focusables[0].focus();
      } else if (typeof dialogEl.focus === 'function') {
        dialogEl.focus();
      }
    }, 0);

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (!disableEscapeRef.current && typeof onCloseRef.current === 'function') {
          e.preventDefault();
          onCloseRef.current();
        }
        return;
      }

      if (e.key !== 'Tab') return;
      const dialogEl = dialogRef?.current;
      if (!dialogEl) return;

      const focusables = getFocusableElements(dialogEl);
      if (focusables.length === 0) {
        e.preventDefault();
        dialogEl.focus();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;

      if (!dialogEl.contains(active)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
      }

      if (e.shiftKey) {
        if (active === first || active === dialogEl) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last) {
        e.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);

    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('keydown', handleKeyDown);

      const trigger = previousFocusRef.current;
      setTimeout(() => {
        if (
          trigger &&
          trigger !== document.body &&
          document.contains(trigger) &&
          !trigger.disabled &&
          typeof trigger.focus === 'function'
        ) {
          trigger.focus();
        } else if (
          fallbackEl &&
          document.contains(fallbackEl) &&
          !fallbackEl.disabled &&
          typeof fallbackEl.focus === 'function'
        ) {
          fallbackEl.focus();
        }
      }, 0);
    };
  }, [isOpen, dialogRef, initialFocusRef, fallbackFocusRef]);
}
