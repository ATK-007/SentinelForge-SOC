export default function App() {
  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border">
        <div className="container mx-auto px-4 py-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded bg-primary flex items-center justify-center text-primary-foreground text-xs font-bold">
              SF
            </div>
            <span className="font-semibold tracking-tight">
              SentinelForge — SOC Command Center
            </span>
          </div>
          <div className="flex items-center gap-3 text-sm text-muted-foreground">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-green-500" />
              <span id="simulation-badge">Simulation Mode</span>
            </span>
          </div>
        </div>
      </header>

      <main className="container mx-auto px-4 py-6">
        <h1 className="text-2xl font-bold mb-6">Welcome to SentinelForge</h1>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[1, 2, 3, 4, 5, 6].map((i) => (
            <div key={i} className="card p-6 border border-border rounded-xl">
              <h3 className="font-semibold mb-2">Component {i}</h3>
              <p className="text-sm text-muted-foreground">
                Placeholder card — real dashboard widgets implemented in
                Phase 7 (Step 22).
              </p>
            </div>
          ))}
        </div>
      </main>

      <footer className="border-t border-border mt-auto py-6">
        <div className="container mx-auto px-4 text-xs text-muted-foreground">
          SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform &bull;
          Simulation Mode &bull; No real telemetry captured
        </div>
      </footer>
    </div>
  );
}
