/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // Risk levels are the primary semantic colour axis in this product, so
        // they are named tokens rather than ad-hoc classes. Keeping them here
        // means one definition drives tables, charts and badges alike.
        risk: {
          critical: '#b91c1c',
          high: '#c2410c',
          medium: '#a16207',
          low: '#15803d',
          unknown: '#4b5563',
        },
        quantum: {
          vulnerable: '#b91c1c',
          impact: '#a16207',
          resilient: '#15803d',
          pqc: '#1d4ed8',
          unknown: '#4b5563',
        },
        surface: {
          base: '#0b1220',
          raised: '#131c2e',
          border: '#243044',
        },
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
};
