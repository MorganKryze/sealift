const WIDTH = 132
const HEIGHT = 14

/**
 * A package's versions on its own axis, from its first earlier version to this one: a tick per earlier version and
 * this one in amber. The strip is decorative; the words beside it carry the count.
 */
export function VersionStrip({ dates, published, words }: { dates: string[]; published: string; words: string }) {
  const times = dates.map((d) => Date.parse(d)).filter((t) => !Number.isNaN(t))
  const at = Date.parse(published)
  const start = times.length > 0 ? Math.min(...times) : at
  const end = Number.isNaN(at) ? Math.max(start, ...times) : Math.max(at, ...times)
  const span = end - start || 1
  const x = (t: number) => 1 + ((t - start) / span) * (WIDTH - 5)
  return (
    <div className="grid grid-cols-[minmax(9rem,max-content)_minmax(0,1fr)] items-center gap-x-4 max-sm:grid-cols-1">
      <svg data-version-strip aria-hidden="true" width={WIDTH} height={HEIGHT} viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="flex-none">
        <rect x="0" y={HEIGHT - 1} width={WIDTH} height="1" className="fill-rule" />
        {times.map((t, i) => (
          <rect key={i} data-earlier x={x(t).toFixed(1)} y="3" width="1" height="8" className="fill-ink-2" />
        ))}
        {Number.isNaN(at) ? null : <rect x={x(at).toFixed(1)} y="0" width="2.5" height={HEIGHT} className="fill-warn" />}
      </svg>
      <p className="text-xs text-muted [overflow-wrap:anywhere]">{words}</p>
    </div>
  )
}
