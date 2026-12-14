import { Globe } from 'lucide-react';

// Approximate SVG coordinates (viewBox 0 0 800 380) for key global cyber hubs
const COUNTRY_COORDS = {
  US: { x: 180, y: 145, name: 'United States' },
  CA: { x: 175, y: 105, name: 'Canada' },
  BR: { x: 270, y: 260, name: 'Brazil' },
  GB: { x: 382, y: 108, name: 'United Kingdom' },
  DE: { x: 412, y: 112, name: 'Germany' },
  NL: { x: 400, y: 108, name: 'Netherlands' },
  FR: { x: 394, y: 122, name: 'France' },
  RO: { x: 438, y: 126, name: 'Romania' },
  RU: { x: 525, y: 88, name: 'Russia' },
  UA: { x: 448, y: 114, name: 'Ukraine' },
  TR: { x: 455, y: 144, name: 'Turkey' },
  NG: { x: 405, y: 215, name: 'Nigeria' },
  ZA: { x: 440, y: 295, name: 'South Africa' },
  AE: { x: 492, y: 176, name: 'UAE' },
  IN: { x: 556, y: 186, name: 'India' },
  CN: { x: 615, y: 145, name: 'China' },
  KP: { x: 646, y: 132, name: 'North Korea' },
  KR: { x: 652, y: 144, name: 'South Korea' },
  JP: { x: 678, y: 142, name: 'Japan' },
  SG: { x: 608, y: 226, name: 'Singapore' },
  VN: { x: 618, y: 196, name: 'Vietnam' },
  AU: { x: 662, y: 292, name: 'Australia' },
};

export function WorldThreatMap({ data = [] }) {
  const maxCount = Math.max(1, ...data.map((d) => d.count || 0));

  return (
    <div className="space-y-4">
      <div className="relative overflow-hidden rounded-lg border border-cyan-500/20 bg-[#050b1a] p-3">
        <svg
          viewBox="0 0 800 360"
          className="h-52 w-full"
          role="img"
          aria-label="Geographic Threat Distribution Map"
        >
          {/* Subtle coordinate grid */}
          <defs>
            <pattern id="mapGrid" width="40" height="40" patternUnits="userSpaceOnUse">
              <path
                d="M 40 0 L 0 0 0 40"
                fill="none"
                stroke="rgba(0, 229, 255, 0.08)"
                strokeWidth="0.7"
              />
            </pattern>
            <radialGradient id="pulseGlow">
              <stop offset="0%" stopColor="#00e5ff" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#00e5ff" stopOpacity="0" />
            </radialGradient>
          </defs>
          <rect width="800" height="360" fill="url(#mapGrid)" />

          {/* Simplified stylized continent silhouettes */}
          <g fill="#0e1b38" stroke="#1e3a6d" strokeWidth="1.2">
            {/* North America */}
            <path d="M95,70 L215,58 L258,96 L220,155 L178,185 L142,175 L108,132 Z" />
            {/* South America */}
            <path d="M225,202 L278,208 L305,250 L275,322 L244,334 L228,270 Z" />
            {/* Europe */}
            <path d="M368,78 L452,74 L468,128 L422,145 L376,136 L364,108 Z" />
            {/* Africa */}
            <path d="M372,155 L452,154 L484,205 L456,304 L415,302 L386,232 L364,190 Z" />
            {/* Asia */}
            <path d="M462,64 L668,72 L702,135 L645,198 L570,218 L510,185 L468,142 Z" />
            {/* Australia */}
            <path d="M612,262 L696,258 L712,308 L652,324 L616,296 Z" />
          </g>

          {/* Threat origin hotspots */}
          {data.map((item) => {
            const coord = COUNTRY_COORDS[item.country_code];
            if (!coord) return null;
            const ratio = (item.count || 1) / maxCount;
            const radius = 5 + ratio * 11;
            const isHot = ratio > 0.65;
            const color = isHot ? '#ff3b5c' : ratio > 0.35 ? '#ff8a00' : '#00e5ff';

            return (
              <g key={item.country_code}>
                <circle cx={coord.x} cy={coord.y} r={radius * 1.9} fill={color} opacity="0.16" />
                <circle
                  cx={coord.x}
                  cy={coord.y}
                  r={radius}
                  fill={color}
                  fillOpacity="0.45"
                  stroke={color}
                  strokeWidth="1.5"
                />
                <circle cx={coord.x} cy={coord.y} r="3" fill="#ffffff" />
                <title>{`${item.country || coord.name} (${item.country_code}): ${item.count} threats`}</title>
              </g>
            );
          })}
        </svg>

        <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <Globe className="h-3.5 w-3.5 text-cyan-400" />
            Hover nodes for country telemetry
          </span>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-rose-500" /> High Volume
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-orange-400" /> Moderate
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-cyan-400" /> Active
            </span>
          </div>
        </div>
      </div>

      {/* Country Breakdown Bars */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {data.slice(0, 6).map((item) => {
          const pct = Math.round(((item.count || 0) / maxCount) * 100);
          return (
            <div
              key={item.country_code || item.country}
              className="rounded-lg border border-slate-200/60 bg-slate-50/70 px-3 py-2 dark:border-cyan-500/15 dark:bg-[#070f23]/80"
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-800 dark:text-slate-200">
                  <span className="mr-1.5 font-mono text-cyan-500">{item.country_code}</span>
                  {item.country}
                </span>
                <span className="font-mono font-semibold text-slate-900 dark:text-white">
                  {item.count}
                </span>
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-blue-500"
                  style={{ width: `${Math.max(8, pct)}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
