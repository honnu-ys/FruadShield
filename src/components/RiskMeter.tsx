import { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import type { RiskLevel } from '../types/fraud';

interface RiskMeterProps {
  score: number;
  riskLevel: RiskLevel;
  size?: number;
}

export function RiskMeter({ score, riskLevel, size = 164 }: RiskMeterProps) {
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    let frameId = 0;
    const start = performance.now();
    const duration = 520;
    const target = Math.max(0, Math.min(100, score));

    const tick = (now: number) => {
      const elapsed = now - start;
      const progress = Math.min(1, elapsed / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayScore(Math.round(target * eased));
      if (progress < 1) {
        frameId = requestAnimationFrame(tick);
      }
    };

    frameId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frameId);
  }, [score]);

  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const tone =
    riskLevel === 'HIGH'
      ? { stroke: '#FF704D', text: 'text-[#FF704D]', label: 'HIGH RISK' }
      : riskLevel === 'MEDIUM'
        ? { stroke: '#F5B749', text: 'text-[#F5B749]', label: 'MEDIUM RISK' }
        : { stroke: '#83D6C5', text: 'text-[#83D6C5]', label: 'LOW RISK' };

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#252B35"
            strokeWidth={strokeWidth}
          />
          <motion.circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={tone.stroke}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset }}
            transition={{ duration: 0.65, ease: [0.16, 1, 0.3, 1] }}
          />
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="font-mono text-4xl font-semibold tracking-tight text-[#E9E4D9] tabular-nums">
            {displayScore}
          </span>
          <span className="mt-0.5 font-mono text-[11px] text-[#9299A5] tabular-nums">/ 100</span>
        </div>
      </div>

      <span className={`mt-3 font-mono text-xs font-semibold tracking-wider ${tone.text}`}>
        {tone.label}
      </span>
    </div>
  );
}
