/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: { 950: '#050a18', 900: '#091126', 800: '#0f1933', 700: '#172446', 600: '#263458' },
        accent: { DEFAULT: '#22d3ee', dim: '#0e7490' },
        sev: { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#38bdf8' },
        ai: { DEFAULT: '#a78bfa', dim: '#4c1d95' },
      },
      fontFamily: { sans: ['Segoe UI', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'], mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'] },
    },
  },
  plugins: [],
};
