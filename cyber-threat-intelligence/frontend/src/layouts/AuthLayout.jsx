import { ShieldCheck, Lock, Activity, Cpu } from 'lucide-react';
import { Outlet } from 'react-router-dom';

export function AuthLayout() {
  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[#040814] px-4 py-10 text-slate-100 cyber-grid-bg">
      {/* Ambient neon glows */}
      <div className="pointer-events-none absolute -left-32 -top-32 h-96 w-96 rounded-full bg-cyan-500/15 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-32 -right-32 h-96 w-96 rounded-full bg-blue-600/15 blur-3xl" />

      <div className="relative z-10 grid w-full max-w-5xl grid-cols-1 overflow-hidden rounded-2xl border border-cyan-500/20 bg-[#081023]/90 shadow-2xl backdrop-blur-xl lg:grid-cols-12">
        {/* Left Cyber Briefing Panel */}
        <div className="flex flex-col justify-between border-b border-cyan-500/15 bg-gradient-to-br from-[#0a1632] to-[#050b18] p-8 lg:col-span-5 lg:border-b-0 lg:border-r">
          <div>
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/40 bg-cyan-500/15 text-cyan-400 shadow-glow-cyan">
                <ShieldCheck className="h-6 w-6" />
              </div>
              <div>
                <h1 className="text-lg font-bold tracking-wide text-white">
                  AEGIS<span className="text-cyan-400">PULSE</span> SOC
                </h1>
                <p className="font-mono text-[11px] uppercase tracking-widest text-slate-400">
                  Threat Intelligence Platform
                </p>
              </div>
            </div>

            <h2 className="mt-8 text-2xl font-bold leading-snug text-white">
              Centralized Cyber Threat Monitoring &amp; IOC Telemetry
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              Monitor real-time threat indicators, inspect IP &amp; URL reputation safely, classify
              anomalous activity with Scikit-learn models, and manage security incidents end-to-end.
            </p>
          </div>

          <div className="mt-8 space-y-3">
            {[
              { icon: Activity, text: 'Multi-source Threat Intel (VirusTotal, AbuseIPDB, OTX)' },
              { icon: Cpu, text: 'Scikit-learn Intrusion Pattern Classification' },
              { icon: Lock, text: 'PostgreSQL / SQLite Audit Logging & Parameterized Query Security' },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.text}
                  className="flex items-center gap-3 rounded-lg border border-cyan-500/15 bg-[#09152f]/70 px-3.5 py-2.5 text-xs text-slate-300"
                >
                  <Icon className="h-4 w-4 shrink-0 text-cyan-400" />
                  <span>{item.text}</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Form Panel */}
        <div className="p-6 sm:p-10 lg:col-span-7">
          <Outlet />
        </div>
      </div>
    </div>
  );
}
