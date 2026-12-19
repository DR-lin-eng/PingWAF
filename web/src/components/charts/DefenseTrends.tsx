import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Area, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { formatSize, formatNumber, formatCompactNumber, formatDateTime } from '@/lib/format'
import type { expandSeries, weekSeries } from '@/lib/defenseSeries'

type Samples = ReturnType<typeof expandSeries>
const colors = { requests: '#21b78b', passed: '#508fe9', filtered: '#f17743', ips: '#ad80ea', bytes: '#0eafc8' }
const series = Object.keys(colors) as Array<keyof typeof colors>
const digits = (n: number) => String(n).padStart(2, '0')
const timeLabel = (epoch: number, dates = false, seconds = false) => {
  const d = new Date(epoch)
  return (dates ? digits(d.getMonth() + 1) + '/' + digits(d.getDate()) + ' ' : '') +
    digits(d.getHours()) + ':' + digits(d.getMinutes()) + (seconds ? ':' + digits(d.getSeconds()) : '')
}
const tooltip = {
  borderRadius: 8, border: '1px solid var(--color-line)', background: 'var(--color-elevated)',
  fontSize: 12, color: 'var(--color-fg-strong)', boxShadow: '0 6px 24px #0002',
}
export function FilterTrend({ samples }: { samples: Samples }) {
  const { t } = useTranslation()
  const [hidden, setHidden] = useState<string[]>([])
  const dates = (samples.at(-1)?.time ?? 0) - (samples[0]?.time ?? 0) >= 86400000
  return (
    <div className="min-w-0">
      <div className="mb-4 flex flex-wrap justify-center gap-x-5 gap-y-2">
        {series.map(key => (
          <button type="button" key={key} aria-pressed={!hidden.includes(key)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-fg-subtle aria-pressed:opacity-100 opacity-50"
            onClick={() => setHidden(prev => prev.includes(key) ? prev.filter(s => s !== key) : [...prev, key])}>
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: colors[key] }} />
            {t('wall.' + key)}
          </button>
        ))}
      </div>
      <div className="h-64 w-full">
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <ComposedChart data={samples} margin={{ left: 0, right: 6, top: 8, bottom: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--color-line)" strokeDasharray="3 5" />
            <XAxis dataKey="time" minTickGap={32} tickFormatter={n => timeLabel(n, dates)} tickLine={false} axisLine={false}
              tick={{ fill: 'var(--color-fg-subtle)', fontSize: 11 }} />
            <YAxis yAxisId="counts" width={42} tickFormatter={formatCompactNumber} axisLine={false} tickLine={false}
              tick={{ fill: 'var(--color-fg-subtle)', fontSize: 11 }} allowDecimals={false} />
            <YAxis yAxisId="bytes" width={64} orientation="right" tickFormatter={formatSize} axisLine={false}
              tick={{ fill: colors.bytes, fontSize: 10 }} tickLine={false} hide={hidden.includes('bytes')} />
            <Tooltip contentStyle={tooltip} labelFormatter={n => formatDateTime(Number(n))}
              formatter={(v, name, item) => [item.dataKey === 'bytes' ? formatSize(Number(v)) : formatNumber(Number(v)), name]} />
            {series.map(key => <Line key={key} dataKey={key} name={t('wall.' + key)}
              yAxisId={key === 'bytes' ? 'bytes' : 'counts'} hide={hidden.includes(key)}
              stroke={colors[key]} strokeWidth={key === 'requests' ? 2.2 : 1.6} strokeOpacity={0.92}
              dot={false} activeDot={{ r: 3 }} type="linear" isAnimationActive={false} />)}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

interface PulseProps {
  data: Array<Samples[number] | ReturnType<typeof weekSeries>[number]>
  metric: 'qps' | 'bps' | 'count'
  dark?: boolean
}
export function PulseChart({ data, metric, dark = false }: PulseProps) {
  const id = useId()
  const { t } = useTranslation()
  const line = metric === 'bps' ? (dark ? '#61cefa' : '#0085bf')
    : metric === 'count' ? '#ff985c' : dark ? '#38e8b4' : '#15966a'
  const tick = { fill: dark ? '#89aab7' : 'var(--color-fg-subtle)', fontSize: 10 }
  const format = (v: number) => metric === 'bps' ? formatSize(v) + '/s'
    : metric === 'qps' ? formatNumber(Math.round(v * 10) / 10) : formatNumber(v)
  return (
    <div className={dark ? 'defense-pulse' : 'h-44'} style={{ width: '100%', minWidth: 0 }}>
      <ResponsiveContainer width="100%" height="100%" minWidth={0}>
        <ComposedChart data={data} margin={{ top: 12, right: 12, bottom: 0, left: 0 }}>
          <defs>
            <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={line} stopOpacity={0.32} />
              <stop offset="100%" stopColor={line} stopOpacity={0.01} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} strokeDasharray="3 4" stroke={dark ? '#284456' : 'var(--color-line)'} />
          <XAxis dataKey="time" tick={tick} tickLine={false} axisLine={false} minTickGap={12}
            tickFormatter={v => metric === 'count' ? timeLabel(v + 86400000 - 1, true).slice(0, 5) : timeLabel(v, false, true)} />
          <YAxis width={metric === 'bps' ? 55 : 35} axisLine={false} tickCount={4} tickLine={false} tick={tick}
            allowDecimals={metric === 'qps'} tickFormatter={metric === 'bps' ? formatSize : formatCompactNumber} />
          <Tooltip contentStyle={dark ? { ...tooltip, background: '#0b2635', borderColor: '#386477', color: '#fff' } : tooltip}
            labelFormatter={n => metric === 'count'
              ? formatDateTime(Number(n)) + ' – ' + formatDateTime(Number(n) + 86400000 - 1)
              : formatDateTime(Number(n))} formatter={v => format(Number(v))} />
          <Area type="linear" name={t('wall.' + metric)} dataKey={metric} stroke={line} fill={'url(#' + id + ')'}
            strokeWidth={2} dot={metric === 'count' ? { r: 2.8, fill: line } : false} isAnimationActive={false} />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  )
}
