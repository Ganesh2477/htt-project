import { motion } from 'framer-motion';

const ACCENT_CLASSES = {
  cyan: 'from-cyan-500/20 to-blue-500/5 border-cyan-500/25 text-cyan-400',
  red: 'from-rose-500/20 to-orange-500/5 border-rose-500/30 text-rose-400',
  amber: 'from-amber-500/20 to-yellow-500/5 border-amber-500/25 text-amber-400',
  blue: 'from-blue-500/20 to-indigo-500/5 border-blue-500/25 text-blue-400',
  neon: 'from-emerald-500/20 to-teal-500/5 border-emerald-500/25 text-emerald-400',
  purple: 'from-violet-500/20 to-purple-500/5 border-violet-500/25 text-violet-400',
};

export function StatCard({
  title,
  value,
  sublabel,
  icon: Icon,
  accent = 'cyan',
  onClick,
  delay = 0,
}) {
  const accentCls = ACCENT_CLASSES[accent] || ACCENT_CLASSES.cyan;

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28, delay }}
      onClick={onClick}
      className={`soc-panel group relative overflow-hidden p-4 ${
        onClick ? 'cursor-pointer hover:-translate-y-0.5 hover:border-cyan-400/50' : ''
      }`}
    >
      <div
        className={`pointer-events-none absolute inset-0 bg-gradient-to-br opacity-50 transition-opacity group-hover:opacity-80 ${accentCls}`}
      />
      <div className="relative flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="truncate text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {title}
          </p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
            {value ?? 0}
          </p>
          {sublabel && (
            <p className="mt-1.5 truncate text-xs text-slate-500 dark:text-slate-400">
              {sublabel}
            </p>
          )}
        </div>
        {Icon && (
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border bg-slate-950/40 ${accentCls}`}
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </motion.div>
  );
}
