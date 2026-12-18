/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: 'var(--soc-bg)',
          surface: 'var(--soc-surface)',
          card: 'var(--soc-card)',
          panel: 'var(--soc-panel)',
          border: 'var(--soc-border)',
          borderLight: 'var(--soc-border-light)',
          cyan: '#06b6d4',
          blue: '#3b82f6',
          indigo: '#6366f1',
          purple: '#8b5cf6',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
          textSecondary: 'var(--soc-text-secondary)',
          textMuted: 'var(--soc-text-muted)',
          textMain: 'var(--soc-text-main)',
        }
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace']
      }
    },
  },
  plugins: [],
}
