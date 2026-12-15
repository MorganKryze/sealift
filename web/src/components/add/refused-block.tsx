import { ArrowRightLeft, Ban, PackageX } from "lucide-react"
import { useId } from "react"

import type { Lookup } from "@/api/adds"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { pythonNeed } from "@/lib/pipReview"
import { dayWords } from "@/lib/signals"

const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`

function Fact({ lookup }: { lookup: Lookup }) {
  const refused = lookup.refused
  if (refused?.kind === "no-wheel" && refused.files === "requires-python") {
    return <p>{`Needs ${pythonNeed(refused.requiresPython, refused.python)}.`}</p>
  }
  if (refused?.kind === "no-wheel" && refused.files === "other-platforms") {
    return <p>{`No wheel for Python ${refused.python ?? ""} on ${refused.platform ?? ""}, only wheels for other platforms.`}</p>
  }
  if (refused?.kind === "no-wheel" && refused.files === "no-files") {
    return <p>No file on the index for this release.</p>
  }
  if (refused?.kind === "no-wheel") {
    return (
      <p className="inline-flex flex-wrap items-center gap-x-1">
        <span>{`Only a source distribution for Python ${refused.python ?? ""} on ${refused.platform ?? ""}.`}</span>
        <Term id="sdist" />
      </p>
    )
  }
  return (
    <ul className="grid gap-1.5">
      {(refused?.entries ?? []).map((entry) => (
        <li key={entry.id}>
          {entry.summary ? <p className="text-ink">{entry.summary}</p> : null}
          <p className="text-xs text-ink-2">
            <span className="font-mono text-ink">{entry.id}</span>
            {` · OSV malicious packages, listed ${dayWords(entry.published ?? entry.modified)}`}
          </p>
        </li>
      ))}
    </ul>
  )
}

/**
 * The packages Check refuses, before the table and outside its count: one listed as malicious, or a pip release with
 * no wheel for the target. Each says what was found and where, with Remove, and Use <name>-binary as the primary
 * where the index holds one.
 */
export function RefusedBlock({ rows, onRemove, onUse }: { rows: Lookup[]; onRemove: (name: string) => void; onUse: (name: string, alternative: string) => void }) {
  const headingId = useId()
  if (rows.length === 0) return null
  const malicious = rows.filter((row) => row.refused?.kind !== "no-wheel").length
  const noWheel = rows.length - malicious
  const counts = [malicious > 0 ? `${plural(malicious, "package", "packages")} listed as malicious` : "", noWheel > 0 ? `${plural(noWheel, "package", "packages")} with no wheel for the target` : ""].filter(Boolean).join(" · ")
  return (
    <section aria-labelledby={headingId} className="tinted-bad animate-enter overflow-hidden rounded-xl">
      <h2 id={headingId} className="flex flex-wrap items-center gap-x-2 gap-y-1 px-4 py-2.5 text-[15px] font-normal text-ink">
        <Ban aria-hidden="true" className="size-4 flex-none text-bad" />
        <span className="font-semibold text-bad">Refused</span> <span className="text-muted">{counts}</span>
      </h2>
      <ul>
        {rows.map((row) => {
          const alternative = row.refused?.kind === "no-wheel" ? row.refused.alternative : undefined
          return (
            <li key={row.name} className="mx-2 mb-2 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-rule-2 bg-bg/60 px-3 py-2.5">
              <p className="min-w-0 basis-56 [overflow-wrap:anywhere]">
                <span className="font-semibold text-ink">{row.name}</span>{" "}
                {row.version ? <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none]">{row.version}</span> : null}
              </p>
              <div className="min-w-0 flex-1 basis-48 text-[13px] text-ink [overflow-wrap:anywhere]">
                <Fact lookup={row} />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" variant="outline" aria-label={`Remove ${row.name}`} onClick={() => onRemove(row.name)}>
                  <PackageX aria-hidden="true" />
                  Remove
                </Button>
                {alternative ? (
                  <Button type="button" onClick={() => onUse(row.name, alternative)}>
                    <ArrowRightLeft aria-hidden="true" />
                    {`Use ${alternative}`}
                  </Button>
                ) : null}
              </div>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
