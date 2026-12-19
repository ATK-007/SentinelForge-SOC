import { useState } from "react";

export default function App() {
  const [mode, setMode] = useState<"light" | "dark">("dark");

  return (
    <div className="min-h-screen transition-colors duration-300" data-theme={mode}>
      <header className="border-b border-sentinel-panel bg-sentinel-panel/80 backdrop-blur sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded bg-sentinel-accent flex items-center justify-center text-sentinel-dark font-bold text-sm">
                SF
              </div>
              <span className="font-bold text-xl tracking-tight text-white">
                SentinelForge
              </span>
              <span className="text-xs font-mono text-sentinel-cyan/70 uppercase tracking-wider">
                {mode.toUpperCase()} MODE
              </span>
            </div>
            <div className="flex items-center gap-3">
              <button
                onClick={() => setMode(mode === "dark" ? "light" : "dark")}
                className="p-2 rounded hover:bg-white/10 text-white transition"
                aria-label="Toggle theme"
              >
                {mode === "dark" ? "☀️" : "🌙"}
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <h1 className="text-3xl font-bold text-white mb-6">SOC Command Center</h1>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="bg-sentinel-panel border border-sentinel-panel/50 rounded-xl p-6">
              <p className="text-xs font-medium text-sentinel-cyan/70 mb-1">Metric {i + 1}</p>
              <p className="text-2xl font-bold text-white">—</p>
            </div>
          ))}
        </div>
      </main>

      <footer className="border-t border-sentinel-panel/50 bg-sentinel-panel py-6 mt-12">
        <div className="max-w-7xl mx-auto px-4 text-center text-sentinel-cyan/50 text-sm">
          SentinelForge — Simulation Mode. Synthetic data only. No real telemetry.
        </div>
      </footer>
    </div>
  );
}
