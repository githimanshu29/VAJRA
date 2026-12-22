'use client';

import {
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { CortexArmMetric } from '@/lib/benchmarks-data';

interface CortexAccuracyChartProps {
  readonly arms: readonly CortexArmMetric[];
}

const BAR_COLORS = ['var(--seal-cobalt)', 'var(--seal-ochre)', 'var(--ink-secondary)'];

/**
 * Minimal flat comparison chart with direct value labels and crisp mineral fills.
 */
export function CortexAccuracyChart({ arms }: CortexAccuracyChartProps) {
  const data = arms.map((arm, idx) => ({
    name: arm.arm.replace(/\s*\(Arm\s+[A-C]\)$/, ''),
    accuracyPct: arm.accuracyPct,
    tokens: arm.tokens,
    p95Ms: arm.p95Ms,
    fill: BAR_COLORS[idx] ?? 'var(--ink-secondary)',
  }));

  return (
    <div className="h-[220px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 44, bottom: 8, left: 4 }}>
          <CartesianGrid stroke="var(--rule-hairline)" strokeDasharray="3 3" horizontal={false} />
          <XAxis
            type="number"
            domain={[0, 100]}
            unit="%"
            tick={{ fill: 'var(--ink-secondary)', fontSize: 12 }}
            axisLine={{ stroke: 'var(--rule-hairline)' }}
            tickLine={false}
          />
          <YAxis
            type="category"
            dataKey="name"
            width={108}
            tick={{ fill: 'var(--ink-primary)', fontSize: 12 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            cursor={{ fill: 'var(--rail-surface)' }}
            contentStyle={{
              backgroundColor: 'var(--sheet-surface)',
              border: '1px solid var(--rule-strong)',
              borderRadius: '2px',
              color: 'var(--ink-primary)',
              fontSize: '12px',
            }}
            formatter={(value) => [`${String(value)}%`, 'Accuracy (N=20)']}
          />
          <Bar dataKey="accuracyPct" barSize={24} radius={[0, 2, 2, 0]} isAnimationActive={false}>
            <LabelList
              dataKey="accuracyPct"
              position="right"
              formatter={(v) => `${String(v)}%`}
              style={{ fill: 'var(--ink-primary)', fontSize: 12, fontWeight: 600 }}
            />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
