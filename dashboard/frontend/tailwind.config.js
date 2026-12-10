/** Tailwind: klasy sa wyszukiwane w szablonach i skryptach; kolory = role z palety (zwalidowanej pod CVD). */
module.exports = {
  content: ["../app/templates/**/*.html", "../app/static/js/**/*.js"],
  theme: {
    extend: {
      colors: {
        page: "#0b0f14",
        surface: { DEFAULT: "#151a21", 2: "#1c232c" },
        line: "rgba(255,255,255,0.08)",
        ink: { DEFAULT: "#e6edf3", 2: "#9aa7b4" },
        accent: "#22d3ee",
        // Kategorie zrodel (kolejnosc stala, nie cykliczna) - paleta ciemna, sprawdzona walidatorem
        src: { usb: "#338ced", task: "#e76624", wmi: "#00a888", prefetch: "#d28e05", browser: "#e24d8b" },
        // Statusy - zarezerwowane, zawsze z ikona i etykieta
        status: { good: "#0aac23", warning: "#fbb315", serious: "#f18a59", critical: "#dc3c3d" },
      },
      fontFamily: {
        sans: ["system-ui", "-apple-system", '"Segoe UI"', "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
