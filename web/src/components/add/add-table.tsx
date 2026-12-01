import { ChevronDown, CircleX, LoaderCircle, TriangleAlert, X } from "lucide-react"
import { Fragment, useState, type ReactNode } from "react"

import type { LookupCve } from "@/api/adds"
import type { components } from "@/api/schema"
import { SeverityMark, severityOf } from "@/components/session/review-panels"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { cveCounts, legendTotals, licenceShown, severityCounts, type AddRow, type Ecosystem } from "@/lib/addRows"
import { cn } from "@/lib/utils"

const SEVERITIES = ["critical", "high", "medium", "low"] as const
const REGISTRY: Record<Ecosystem, string> = { npm: "npm", pip: "PyPI" }
const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`

// Dates read in the viewer's zone, the year only when it is not this one.
function day(value: string, now = new Date()): string {
  const date = new Date(value)
  const sameYear = date.getFullYear() === now.getFullYear()
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", ...(sameYear ? {} : { year: "numeric" }) }).format(date)
}

/** When the CVE lists were last updated: today with its time, else the day and the time. */
export function updated(value: string, now = new Date()): string {
  const date = new Date(value)
  const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(date)
  return date.toDateString() === now.toDateString() ? `today, ${time}` : `${day(value, now)}, ${time}`
}

function fixOf(cve: LookupCve, ecosystem: Ecosystem): string {
  if (!cve.fixedIn) return "No fixed version"
  return cve.fixPublished === false ? `${cve.fixedIn} not on ${REGISTRY[ecosystem]}` : `Fixed in ${cve.fixedIn}`
}

type Open = "version" | "cves" | "licence" | "hidden"
export type Tone = "bad" | "warn" | undefined

// A tinted row is closed on all four sides across its cells; a detail row under it shares its tint and closes it.
export function edges(tone: Tone, top: boolean, bottom: boolean): string {
  if (!tone) return "[&>td]:border-b [&>td]:border-rule [@media(hover:hover)_and_(pointer:fine)]:hover:[&>td]:bg-hover"
  return cn(
    tone === "bad" ? "[&>td]:bg-bad-tint [&>td]:border-bad-line" : "[&>td]:bg-warn-tint [&>td]:border-warn-line",
    "[&>td:first-child]:border-l [&>td:last-child]:border-r",
    top && "[&>td]:border-t [&>td:first-child]:rounded-tl-lg [&>td:last-child]:rounded-tr-lg",
    bottom && "[&>td]:border-b [&>td:first-child]:rounded-bl-lg [&>td:last-child]:rounded-br-lg",
  )
}

const cell = "px-3 py-2.5 align-middle"
const muted = "text-muted"

interface AddTableProps {
  rows: AddRow[]
  ecosystem: Ecosystem
  withProject: boolean
  onRemove(key: string): void
  onVersion(key: string, version: string): void
  /** Rows drawn after the packages, given the table's column count: the missing peers of an add to a project. */
  after?(columns: number): ReactNode
}

/** The packages of an add, one row each, every fact in its fixed column under the legend and its totals. */
export function AddTable({ rows, ecosystem, withProject, onRemove, onVersion, after }: AddTableProps) {
  const [open, setOpen] = useState<Record<string, Open | undefined>>({})
  const totals = legendTotals(rows)
  const split = totals.cves.some((n) => n > 0)
  const database = rows.map((row) => row.lookup?.tree?.cveDatabase).filter((d): d is string => Boolean(d)).sort().at(-1)
  const facts = 5 + (withProject ? 1 : 0)
  const columns = facts + (split ? 4 : 1) + 1
  const toggle = (key: string, what: Open) => setOpen((now) => ({ ...now, [key]: now[key] === what ? undefined : what }))
  const th = "px-3 py-2 text-left text-xs font-medium text-muted"

  return (
    <div className="relative overflow-x-auto">
      <table className="w-full min-w-[46rem] border-separate border-spacing-0 text-[13px]">
        <thead>
          <tr>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Package</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Version</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Released</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Publisher</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Licence</th>
            {withProject ? <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom text-right")}>Pulls in</th> : null}
            <th scope="col" colSpan={split ? 4 : 1} className={cn(th, "text-right whitespace-nowrap", split && "text-center")}>
              Known CVEs <Term id="cve" />
            </th>
            <th scope="col" rowSpan={split ? 2 : 1} className="w-10">
              <span className="sr-only">Remove</span>
            </th>
          </tr>
          {split ? (
            <tr>
              {SEVERITIES.map((s) => (
                <th key={s} scope="col" className={cn(th, "w-16 text-center")}>
                  <SeverityMark severity={s} className="flex-col gap-0.5 text-xs" />
                </th>
              ))}
            </tr>
          ) : null}
          <tr className="bg-hover">
            <th scope="colgroup" colSpan={facts} className="border-b-2 border-ink px-3 py-2.5 text-left font-normal text-ink-2">
              <span className="inline-flex flex-wrap items-baseline gap-x-4 gap-y-1">
                <span>
                  <span className="figure text-[15px] text-ink">{COUNT.format(totals.packages)}</span> {totals.packages === 1 ? "package" : "packages"}
                  {withProject && totals.hidden > 0 ? <span>{` · ${plural(totals.hidden, "hidden dependency", "hidden dependencies")}`}</span> : null}
                </span>
                {database ? <span className="text-xs text-muted">{`CVE lists updated ${updated(database)}`}</span> : null}
              </span>
            </th>
            {split ? (
              totals.cves.map((n, i) => (
                <th key={SEVERITIES[i]} scope="col" data-testid="cve-total" className="figure border-b-2 border-ink px-3 py-2.5 text-center text-[15px] text-ink">
                  {COUNT.format(n)}
                </th>
              ))
            ) : (
              <th scope="col" data-testid="cve-totals" className="figure border-b-2 border-ink px-3 py-2.5 text-right text-[15px] text-ink">
                0
              </th>
            )}
            <td className="border-b-2 border-ink" />
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const lookup = row.lookup
            const name = row.name
            const remove = (
              <td className={cn(cell, "w-10 px-1 text-right")}>
                <Button type="button" variant="ghost" size="icon" className="max-sm:size-11" aria-label={`Remove ${name}`} onClick={() => onRemove(row.key)}>
                  <X aria-hidden="true" />
                </Button>
              </td>
            )
            const nameCell = <td className={cn(cell, "min-w-40 font-semibold text-ink [overflow-wrap:anywhere]")}>{name}</td>

            if (row.state === "unknown" || row.state === "malformed") {
              const words = row.state === "unknown" ? `No package with this name on ${REGISTRY[ecosystem]}` : (lookup?.rule ?? "Breaks the name rule")
              return (
                <Fragment key={row.key}>
                <tr data-tone="bad" className={edges("bad", true, true)}>
                  {nameCell}
                  <td colSpan={columns - 2} className={cn(cell, "text-ink")}>
                    <span className="inline-flex items-start gap-2">
                      <CircleX aria-hidden="true" className="mt-px size-4 flex-none text-bad" />
                      <span className="[overflow-wrap:anywhere]">{words}</span>
                    </span>
                  </td>
                  {remove}
                </tr>
                </Fragment>
              )
            }

            const tone: Tone = row.state === "too-new" ? "warn" : undefined
            const shown = open[row.key]
            const counts = cveCounts(lookup)
            const tree = lookup?.tree
            const majors = lookup?.majors ?? []
            const version = lookup?.version ?? row.version
            const looking = row.state === "looking-up"
            const licence = lookup?.licence
            const shownLicence = licence?.state === "stated" && licence.expression ? licenceShown(licence.expression) : undefined
            const detail = shown !== undefined || tone === "warn"

            const facts: ReactNode = looking ? (
              <>
                <td className={cell}>
                  <span className="inline-flex items-center gap-1.5 text-muted">
                    <LoaderCircle aria-hidden="true" className="size-4 motion-safe:animate-spin" />
                    Looking up
                  </span>
                </td>
                <td colSpan={columns - 3} className={cell}>
                  <span aria-hidden="true" className="block h-2 w-2/3 rounded-full bg-hover" />
                </td>
              </>
            ) : (
              <>
                <td className={cell}>
                  {majors.length > 1 && version ? (
                    <button
                      type="button"
                      aria-expanded={shown === "version"}
                      onClick={() => toggle(row.key, "version")}
                      className="inline-flex min-h-8 items-center gap-1 rounded-md border border-field bg-bg px-2 font-mono text-[13px] font-semibold text-ink [overflow-wrap:anywhere] [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                    >
                      <span className="min-w-0">{version}</span>
                      <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", shown === "version" && "rotate-180")} />
                    </button>
                  ) : version ? (
                    <span className="font-mono font-semibold text-ink [overflow-wrap:anywhere]">{version}</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "whitespace-nowrap")}>
                  {lookup?.published ? (
                    tone === "warn" ? (
                      <span className="inline-flex items-center gap-1 font-medium text-warn">
                        <TriangleAlert aria-hidden="true" className="size-3.5" />
                        <span className="text-warn">{day(lookup.published)}</span>
                      </span>
                    ) : (
                      <span className="text-ink-2">{day(lookup.published)}</span>
                    )
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "[overflow-wrap:anywhere]")}>
                  {lookup?.publisher.state === "named" && lookup.publisher.name ? (
                    <span className="text-ink-2">{lookup.publisher.name}</span>
                  ) : lookup?.publisher.state === "no-attestation" ? (
                    <span className="text-ink-2">No attestation</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "[overflow-wrap:anywhere]")}>
                  {shownLicence ? (
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="text-ink-2">{shownLicence.first}</span>
                      {shownLicence.more > 0 ? (
                        <button
                          type="button"
                          aria-expanded={shown === "licence"}
                          aria-label={`${shownLicence.more} more ${shownLicence.more === 1 ? "licence" : "licences"} of ${name}`}
                          onClick={() => toggle(row.key, "licence")}
                          className="inline-flex min-h-8 min-w-8 items-center justify-center rounded-md border border-field bg-bg px-1.5 text-xs font-semibold text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                        >
                          {`+${shownLicence.more}`}
                        </button>
                      ) : null}
                    </span>
                  ) : licence?.state === "not-stated" ? (
                    <span className="text-ink-2">Not stated</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                {withProject ? (
                  <td className={cn(cell, "text-right")}>
                    {!tree ? (
                      <span className={muted}>Not available</span>
                    ) : tree.hidden.length > 0 ? (
                      <button
                        type="button"
                        aria-expanded={shown === "hidden"}
                        aria-label={`${plural(tree.hidden.length, "hidden dependency", "hidden dependencies")} of ${name}`}
                        onClick={() => toggle(row.key, "hidden")}
                        className="inline-flex min-h-8 min-w-8 items-center justify-end gap-0.5 rounded-md px-1.5 font-semibold text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                      >
                        <span className="figure">{COUNT.format(tree.hidden.length)}</span>
                        <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", shown === "hidden" && "rotate-180")} />
                      </button>
                    ) : (
                      <span className={muted}>0</span>
                    )}
                  </td>
                ) : null}
                {!tree ? (
                  <td colSpan={split ? 4 : 1} className={cn(cell, "text-right", muted)}>
                    Not available
                  </td>
                ) : split ? (
                  counts.map((n, i) => (
                    <td key={SEVERITIES[i]} className={cn(cell, "text-center")}>
                      {n > 0 ? (
                        <button
                          type="button"
                          aria-expanded={shown === "cves"}
                          aria-label={`${n} ${SEVERITIES[i]} ${n === 1 ? "CVE" : "CVEs"} on ${name}`}
                          onClick={() => toggle(row.key, "cves")}
                          className="inline-flex min-h-8 min-w-8 items-center justify-center rounded-md px-1.5 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                        >
                          <SeverityMark severity={SEVERITIES[i]} count={n} />
                        </button>
                      ) : (
                        <span className={muted}>0</span>
                      )}
                    </td>
                  ))
                ) : (
                  <td className={cn(cell, "text-right")}>
                    <span className={muted}>0</span>
                  </td>
                )}
              </>
            )

            return (
              <Fragment key={row.key}>
                <tr data-tone={tone} className={edges(tone, true, !detail)}>
                  {nameCell}
                  {facts}
                  {remove}
                </tr>
                {shown === "version" && !looking ? (
                  <Detail label="Version" columns={columns} tone={tone} last={tone !== "warn"}>
                    <span role="group" aria-label={`Versions of ${name}`} className="inline-flex flex-wrap gap-1 rounded-lg border border-rule-2 bg-hover p-0.5">
                      {majors.map((major, i) => (
                        <button
                          key={major}
                          type="button"
                          aria-pressed={major === version}
                          onClick={() => {
                            setOpen((now) => ({ ...now, [row.key]: undefined }))
                            if (major !== version) onVersion(row.key, major)
                          }}
                          className={cn("inline-flex min-h-8 items-center gap-2 rounded-md px-2.5 text-left", major === version ? "bg-bg font-semibold text-ink shadow-sm" : "text-ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-sel")}
                        >
                          <span className="font-mono [overflow-wrap:anywhere]">{major}</span>
                          <span className="text-xs text-muted">{i === 0 ? "newest" : `newest ${major.split(".")[0]}.x`}</span>
                        </button>
                      ))}
                    </span>
                  </Detail>
                ) : null}
                {shown === "cves" && tree ? (
                  <Detail label="Known CVEs" columns={columns} tone={tone} last={tone !== "warn"}>
                    <ul aria-label={`Known CVEs of ${name}`} className="grid gap-1">
                      {tree.cves.map((cve) => (
                        <li key={`${cve.id} ${cve.package ?? ""}`} className="flex flex-wrap items-baseline gap-x-4 gap-y-0.5">
                          <span className="font-mono text-xs text-ink [overflow-wrap:anywhere]">{cve.id}</span>
                          <SeverityMark severity={severityOf(cve)} />
                          <span className="text-ink-2 [overflow-wrap:anywhere]">{fixOf(cve, ecosystem)}</span>
                        </li>
                      ))}
                    </ul>
                  </Detail>
                ) : null}
                {shown === "licence" && licence?.expression ? (
                  <Detail label="Licence" columns={columns} tone={tone} last={tone !== "warn"}>
                    <span className="text-ink-2 [overflow-wrap:anywhere]">{licence.expression}</span>
                  </Detail>
                ) : null}
                {shown === "hidden" && tree
                  ? tree.hidden.map((dep, i) => <HiddenRow key={`${dep.name} ${dep.version}`} dep={dep} split={split} tone={tone} last={tone !== "warn" && i === tree.hidden.length - 1} withProject={withProject} />)
                  : null}
                {tone === "warn" ? (
                  <Detail label="Version" columns={columns} tone={tone} last>
                    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-2">
                      <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                        <TriangleAlert aria-hidden="true" className="size-4 text-warn" />
                        Too new for this instance
                      </span>
                      {lookup?.accepted ? (
                        <Button type="button" variant="outline" size="sm" onClick={() => onVersion(row.key, lookup.accepted as string)}>
                          {`Use ${lookup.accepted}`}
                        </Button>
                      ) : null}
                    </span>
                  </Detail>
                ) : null}
              </Fragment>
            )
          })}
          {after?.(columns)}
        </tbody>
      </table>
    </div>
  )
}

type Hidden = components["schemas"]["AddedPackage"]

// A hidden dependency reads as an added package in the same columns, its name indented in regular weight.
function HiddenRow({ dep, split, tone, last, withProject }: { dep: Hidden; split: boolean; tone: Tone; last: boolean; withProject: boolean }) {
  const counts = severityCounts(dep.cves)
  return (
    <tr data-hidden className={edges(tone, false, last)}>
      <td className={cn(cell, "pl-7 text-ink-2 [overflow-wrap:anywhere]")}>{dep.name}</td>
      <td className={cn(cell, "font-mono font-semibold text-ink [overflow-wrap:anywhere]")}>{dep.version}</td>
      <td className={cn(cell, "whitespace-nowrap")}>{dep.published ? <span className="text-ink-2">{day(dep.published)}</span> : <span className={muted}>Not available</span>}</td>
      <td className={cn(cell, "[overflow-wrap:anywhere]")}>
        {dep.publisher.state === "named" && dep.publisher.name ? (
          <span className="text-ink-2">{dep.publisher.name}</span>
        ) : dep.publisher.state === "no-attestation" ? (
          <span className="text-ink-2">No attestation</span>
        ) : (
          <span className={muted}>Not available</span>
        )}
      </td>
      <td className={cell} />
      {withProject ? <td className={cell} /> : null}
      {split ? (
        counts.map((n, i) => (
          <td key={SEVERITIES[i]} className={cn(cell, "text-center")}>
            {n > 0 ? <SeverityMark severity={SEVERITIES[i]} count={n} /> : <span className={muted}>0</span>}
          </td>
        ))
      ) : (
        <td className={cn(cell, "text-right")}>
          <span className={muted}>0</span>
        </td>
      )}
      <td className={cell} />
    </tr>
  )
}

function Detail({ label, columns, tone, last, children }: { label: string; columns: number; tone: Tone; last: boolean; children: ReactNode }) {
  return (
    <tr className={edges(tone, false, last)}>
      <td className={cn(cell, "pt-1 align-top text-xs font-medium text-muted")}>{label}</td>
      <td colSpan={columns - 1} className={cn(cell, "pt-1")}>
        {children}
      </td>
    </tr>
  )
}
