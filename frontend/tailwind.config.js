/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: { 950: '#060a13', 900: '#0a1020', 800: '#0e1628', 700: '#16213a', 600: '#22304f' },
        accent: { DEFAULT: '#22d3ee', dim: '#0e7490' },
        sev: { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#38bdf8' },
        ai: { DEFAULT: '#a78bfa', dim: '#4c1d95' },
      },
      fontFamily: { sans: ['ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'], mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'] },
    },
  },
  plugins: [],
};
