/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        sentinel: {
          dark: "#0b1120",
          panel: "#111827",
          accent: "#00d4aa",
          cyan: "#38bdf8",
          pink: "#f472b6",
          amber: "#fbbf24",
        },
      },
    },
  },
  plugins: [],
}
