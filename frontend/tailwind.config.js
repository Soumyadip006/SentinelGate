/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx,ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        serif: ['"Newsreader"', "Georgia", "Cambria", "serif"],
        sans: ['"Plus Jakarta Sans"', "system-ui", "-apple-system", "sans-serif"],
        mono: [
          '"JetBrains Mono"',
          "Cascadia Code",
          "ui-monospace",
          "SFMono-Regular",
          "monospace",
        ],
      },
      colors: {
        canvas: "var(--bg-canvas)",
        card: "var(--bg-card)",
        well: "var(--bg-well)",
        ink: "var(--text-ink)",
        muted: "var(--text-muted)",
        hairline: "var(--border-hairline)",
        accent: "var(--accent-primary)",
        safe: "var(--accent-safe)",
        crimson: "var(--accent-block)",
        violet: "var(--accent-hitl)",
      },
    },
  },
  plugins: [],
};
