import { memo, useId, useMemo, useState } from 'react'
import { geoNaturalEarth1, geoPath, geoGraticule10 } from 'd3-geo'
import { useTranslation } from 'react-i18next'
import type { DefenseSource } from '@/api/defenseAnalytics'
import { countryName } from '@/lib/countryNames'
import { formatNumber } from '@/lib/format'
import { COUNTRY_CENTROIDS, worldFeatures } from './world'
import { ISO_NUMERIC_TO_ALPHA2 } from './isoNumeric'

// Compute the geography once. Polls only update markers and route counts.
// The sink is a labelled WAF symbol outside the map, never a guessed IP.
const projection = geoNaturalEarth1().fitExtent([[16, 12], [860, 456]], worldFeatures)
const path = geoPath(projection)
const graticule = path(geoGraticule10()) ?? ''
const land = worldFeatures.features.map((f, i) => ({
  id: i,
  code: ISO_NUMERIC_TO_ALPHA2[String(f.id ?? '')],
  d: path(f) ?? '',
}))
const sink = [914, 228]

export const DefenseMap = memo(function DefenseMap({ sources, paused }: { sources: DefenseSource[]; paused: boolean }) {
  const { i18n, t } = useTranslation()
  const [hover, setHover] = useState('')
  const gradient = useId()
  const pins = useMemo(() => {
    const visible = sources.filter(s => s.kind === 'country' && s.count > 0)
    const max = Math.max(1, ...visible.map(s => s.count))
    return visible.flatMap(s => {
      const centroid = COUNTRY_CENTROIDS.get(s.label)
      const point = centroid && projection(centroid)
      if (!point) return []
      const [x, y] = point
      const intensity = Math.sqrt(s.count / max)
      return [{
        x, y, code: s.label, count: s.count, intensity,
        line: 'M ' + x + ' ' + y + ' Q ' + ((sink[0] + x) / 2) + ' ' + (Math.min(y, sink[1]) - (sink[0] - x) * 0.15) + ' ' + sink.join(' '),
      }]
    })
  }, [sources])
  const heat = new Map(pins.map(p => [p.code, p.intensity]))
  const selected = pins.find(p => p.code === hover) ?? pins[0]
  const name = (code: string) => countryName(code, i18n.language)
  return (
    <div className="defense-geo">
      <svg viewBox="0 0 960 470" role="img" aria-label={t('wall.map')}>
        <defs>
          <linearGradient id={gradient}>
            <stop offset="0%" stopColor="#ff9062" />
            <stop offset="100%" stopColor="#32e2b1" />
          </linearGradient>
        </defs>
        <path d={graticule} fill="none" stroke="#254755" opacity=".45" strokeWidth=".7" />
        {land.map(f => (
          <path key={f.id} d={f.d} stroke="#457482" strokeWidth=".75"
            fill={heat.has(f.code) ? '#289987' : '#143647'} fillOpacity={heat.has(f.code) ? 0.42 + (heat.get(f.code) ?? 0) / 2 : 0.84} />
        ))}
        {pins.slice(0, 16).map((p, i) => (
          <g key={p.code} opacity={hover && hover !== p.code ? 0.18 : 1}>
            <path d={p.line} fill="none" stroke={'url(#' + gradient + ')'} opacity={0.38 + p.intensity * 0.5} strokeWidth={1 + p.intensity} />
            {!paused && <path d={p.line} pathLength="100" fill="none" stroke="#ffd4aa" strokeWidth="2.8"
              strokeLinecap="round" strokeDasharray="2 98" className="defense-route" style={{ animationDelay: (-i * 0.47) + 's' }} />}
          </g>
        ))}
        {[...pins].reverse().map(p => (
          <g key={p.code} transform={'translate(' + p.x + ',' + p.y + ')'} tabIndex={0}
            onFocus={() => setHover(p.code)} onBlur={() => setHover('')}
            onMouseEnter={() => setHover(p.code)} onMouseLeave={() => setHover('')}
            aria-label={name(p.code) + ' · ' + formatNumber(p.count)} role="img">
            <title>{name(p.code)} · {formatNumber(p.count)}</title>
            <circle r={9 + p.intensity * 11} fill="#fa7b45" opacity=".15" stroke="#ff955e" />
            <circle r={5 + p.intensity * 7} fill="none" stroke="#ff915c" opacity=".8" />
            <circle r={2.5 + p.intensity * 3} fill="#ff9757" stroke="#ffebbc" />
          </g>
        ))}
        <g transform={'translate(' + sink.join(',') + ')'}>
          <circle r="32" fill="#0e443f" opacity=".65" stroke="#36dfb9" />
          <path d="M0 -19 L16 -12 V-1 Q16 11 0 20 Q-16 11 -16 -1 V-12 Z M-8 -1 l6 6 10 -11"
            fill="none" stroke="#6bf7ce" strokeWidth="2.8" strokeLinejoin="round" />
          <text x="0" y="52" fill="#86f6d8" fontWeight="700" textAnchor="middle" fontSize="16">WAF</text>
        </g>
      </svg>
      <div className="defense-geo-caption">
        <span>{t('wall.mapHint')}</span>
        {selected ? <strong>{name(selected.code)} · {formatNumber(selected.count)}</strong> : <span>{t('wall.noGeo')}</span>}
      </div>
    </div>
  )
})
