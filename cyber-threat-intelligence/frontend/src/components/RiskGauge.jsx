import { motion } from 'framer-motion';

export function RiskGauge({ score = 0, label = 'Risk Score', size = 156 }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75; // 270 degree gauge
  const offset = arcLength - (clamped / 100) * arcLength;

  let strokeColor = '#00ff9d';
  let textColor = 'text-emerald-400';
  let tier = 'Low Risk';

  if (clamped >= 75) {
    strokeColor = '#ff3b5c';
    textColor = 'text-rose-400';
    tier = 'Critical Risk';
  } else if (clamped >= 50) {
    strokeColor = '#ff8a00';
    textColor = 'text-orange-400';
    tier = 'High Risk';
  } else if (clamped >= 25) {
    strokeColor = '#facc15';
    textColor = 'text-amber-400';
    tier = 'Moderate Risk';
  }

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="rotate-[135deg]">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.16)"
            strokeWidth={strokeWidth}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />
          <motion.circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth={strokeWidth}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
            initial={{ strokeDashoffset: arcLength }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 0.75, ease: 'easeOut' }}
            style={{ filter: `drop-shadow(0 0 8px ${strokeColor}66)` }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`font-mono text-3xl font-bold ${textColor}`}>{clamped}</span>
          <span className="text-[10px] font-semibold uppercase tracking-widest text-slate-400">
            / 100
          </span>
        </div>
      </div>
      <p className=" -mt-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
        {label}
      </p>
      <p className={`mt-0.5 text-xs font-semibold ${textColor}`}>{tier}</p>
    </div>
  );
}
