// Non-sensitive theme preference helpers (dark default, no credential storage).

export const THEME_STORAGE_KEY = 'tgam_soc_theme';
export const VALID_THEMES = new Set(['dark', 'light']);

export function normalizeTheme(value) {
  return value === 'light' ? 'light' : 'dark';
}

export function getStoredTheme() {
  try {
    const raw = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    return normalizeTheme(raw);
  } catch {
    return 'dark';
  }
}

export function applyTheme(theme) {
  const normalized = normalizeTheme(theme);
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.classList.toggle('dark', normalized === 'dark');
    document.documentElement.style.colorScheme = normalized;
  }
  return normalized;
}

export function setStoredTheme(theme) {
  const normalized = applyTheme(theme);
  try {
    globalThis.localStorage?.setItem(THEME_STORAGE_KEY, normalized);
  } catch {
    // Ignore storage access errors
  }
  return normalized;
}

export function toggleTheme(currentTheme) {
  const next = normalizeTheme(currentTheme) === 'dark' ? 'light' : 'dark';
  return setStoredTheme(next);
}
