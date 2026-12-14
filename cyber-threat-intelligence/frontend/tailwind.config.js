/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      colors: {
        soc: {
          bg: '#040814',
          surface: '#091124',
          card: '#0d172e',
          border: '#1a2c4e',
          cyan: '#00e5ff',
          neon: '#00ff9d',
          blue: '#3b82f6',
          purple: '#8b5cf6',
          critical: '#ff3b5c',
          high: '#ff8a00',
          medium: '#facc15',
          low: '#22c55e',
        },
      },
      boxShadow: {
        'glow-cyan': '0 0 24px rgba(0, 229, 255, 0.16)',
        'glow-neon': '0 0 24px rgba(0, 255, 157, 0.14)',
        'glow-red': '0 0 24px rgba(255, 59, 92, 0.18)',
      },
      backgroundImage: {
        'soc-grid':
          'linear-gradient(to right, rgba(0, 229, 255, 0.04) 1px, transparent 1px), linear-gradient(to bottom, rgba(0, 229, 255, 0.04) 1px, transparent 1px)',
      },
    },
  },
  plugins: [],
};
