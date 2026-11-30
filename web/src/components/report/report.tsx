import { ArrowDown, ArrowRight, ArrowUp, Archive, CircleCheck, Package, Shield } from "lucide-react"
import { useId, type ReactNode } from "react"

import { CopyControl } from "@/components/copy-control"
import { useBrand } from "@/components/frame/brand"
import { crossingLabel } from "@/components/import/archive-row"
import { Checks } from "@/components/import/sha-block"
import { Term } from "@/components/ui/term"
import type { ImportReport } from "@/import/api/queries"
import { cn, formatBytes } from "@/lib/utils"

import { Changes, CvesLeft, Jumps, SeverityMark, Yanked } from "./report-lists"

const COUNT = new Intl.NumberFormat("en-US")
const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const
const sum = (values: number[]) => values.reduce((total, n) => total + n, 0)

/** The report's permanent address, absolute from the page's origin, both parts escaped. */
export function reportAddress(origin: string, user: string, id: string): string {
  return `${origin}/reports/${encodeURIComponent(user)}/${encodeURIComponent(id)}`
}

/** A time in the reader's zone, as the head says it: "today at 14:41", "yesterday at 16:02", "20 Oct at 09:00". */
export function whenWords(at: string, now = new Date()): string {
  const date = new Date(at)
  const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(date)
  const yesterday = new Date(now)
  yesterday.setDate(now.getDate() - 1)
  if (date.toDateString() === now.toDateString()) return `today at ${time}`
  if (date.toDateString() === yesterday.toDateString()) return `yesterday at ${time}`
  const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", ...(date.getFullYear() === now.getFullYear() ? {} : { year: "numeric" as const }) }).format(date)
  return `${day} at ${time}`
}

/** A UTC day, YYYY-MM-DD, as "24 Nov 2026": the day the review signs, the same in every zone. */
function utcDay(day: string): string {
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }).format(new Date(`${day}T00:00:00Z`))
}

function Section({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={id} className="mt-8">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 id={id} className="text-lg font-semibold tracking-tight text-ink">
          {title}
        </h2>
        {aside}
      </div>
      {children}
    </section>
  )
}

function Change({ before, after }: { before: number; after: number }) {
  const d = after - before
  const Icon = d < 0 ? ArrowDown : ArrowUp
  return (
    <span className={cn("mt-1 inline-flex w-fit items-center gap-0.5 rounded-full border px-1.5 font-mono text-xs leading-5 font-semibold", d < 0 ? "border-ok-line text-ok" : d > 0 ? "border-bad-line text-bad" : "border-rule-2 text-muted")}>
      {d === 0 ? null : <Icon aria-hidden="true" className="size-3" />}
      {d < 0 ? `−${Math.abs(d)}` : d > 0 ? `+${d}` : "0"}
    </span>
  )
}

/** Before and after, the after in weight 600; the arrow reads "to". */
function Move({ before, after, large }: { before: number; after?: number; large?: boolean }) {
  return (
    <span className={cn("inline-flex flex-wrap items-baseline gap-x-1.5 tabular-nums", large ? "text-[34px] leading-none" : "text-[19px] leading-tight")}>
      <span className="text-muted">{COUNT.format(before)}</span>
      {after === undefined ? null : (
        <>
          <ArrowRight aria-hidden="true" className={cn("self-center text-muted", large ? "size-5" : "size-3.5")} />
          <span className="sr-only"> to </span>
          <span className="font-semibold text-ink">{COUNT.format(after)}</span>
        </>
      )}
    </span>
  )
}

/** The known CVEs before and after, in total and by severity, and the packages the major jumps move: one table, a column per severity. */
function Figures({ figures }: { figures: NonNullable<ImportReport["review"]["figures"]> }) {
  const after = figures.cvesAfter
  const unknown = (figures.cvesBefore[4] ?? 0) > 0 || (after?.[4] ?? 0) > 0
  const shown = SEVERITIES.filter((s) => s !== "unknown" || unknown)
  const th = "px-4 pt-3 pb-1 text-left align-bottom text-[13px] font-medium"
  const td = "px-4 pb-3 align-top"
  return (
    <div className="overflow-x-auto border-t border-rule">
      <table className="w-full min-w-0 border-collapse">
        <caption className="sr-only">Known CVEs before and after this crossing, by severity</caption>
        <thead>
          <tr>
            <th scope="col" className={cn(th, "text-ink")}>
              <span className="inline-flex items-center gap-1.5">
                <Shield aria-hidden="true" className="size-3.5 text-ink-2" />
                Known CVEs
                <Term id="cve" />
              </span>
            </th>
            {shown.map((s) => (
              <th key={s} scope="col" className={cn(th, "border-l border-rule")}>
                <SeverityMark severity={s} />
              </th>
            ))}
            <th scope="col" className={cn(th, "border-l border-rule text-ink-2")}>
              <span className="inline-flex items-center gap-1">
                Major jumps
                <Term id="major-jump" />
              </span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td className={td}>
              <span className="grid gap-1">
                <Move before={sum(figures.cvesBefore)} after={after ? sum(after) : undefined} large />{" "}
                {after ? <Change before={sum(figures.cvesBefore)} after={sum(after)} /> : <span className="text-[13px] text-muted">not checked together</span>}
              </span>
            </td>
            {shown.map((s) => {
              const i = SEVERITIES.indexOf(s)
              return (
                <td key={s} className={cn(td, "border-l border-rule")}>
                  <span className="grid gap-1">
                    <Move before={figures.cvesBefore[i] ?? 0} after={after ? (after[i] ?? 0) : undefined} />
                    {after ? (
                      <>
                        {" "}
                        <Change before={figures.cvesBefore[i] ?? 0} after={after[i] ?? 0} />
                      </>
                    ) : null}
                  </span>
                </td>
              )
            })}
            <td className={cn(td, "border-l border-rule text-[19px] font-semibold text-ink tabular-nums")}>{COUNT.format(figures.jumps)}</td>
          </tr>
        </tbody>
      </table>
    </div>
  )
}

/** Whether every package of the import is in Nexus across its attempts: the one case the band turns green. */
export function allInNexus(report: ImportReport): boolean {
  return report.outcome === "complete" && report.packages.total > 0 && report.packages.inNexus === report.packages.total
}

function Band({ report }: { report: ImportReport }) {
  const ok = allInNexus(report)
  const { inNexus, total } = report.packages
  return (
    <p data-band className={cn("flex flex-wrap items-center gap-x-1.5 gap-y-1 px-4 py-3 text-[15px]", ok ? "tinted-ok" : "bg-canvas")}>
      {ok ? <CircleCheck aria-hidden="true" className="mr-1 size-4.5 flex-none text-ok" /> : <Package aria-hidden="true" className="mr-1 size-4.5 flex-none text-ink-2" />}
      {ok ? (
        <span>
          <b className="font-semibold text-ink tabular-nums">{`${COUNT.format(inNexus)} ${inNexus === 1 ? "package" : "packages"}`}</b> in Nexus
        </span>
      ) : (
        <span>
          <b className="font-semibold text-ink tabular-nums">{COUNT.format(inNexus)}</b>
          {" of "}
          <b className="font-semibold text-ink tabular-nums">{COUNT.format(total)}</b>
          {" packages in Nexus"}
        </span>
      )}
      {report.repository ? (
        <>
          {" "}
          <span aria-hidden="true">·</span>{" "}
          <span className="font-mono text-xs text-ink-2 [overflow-wrap:anywhere]">{report.repository}</span>
        </>
      ) : null}
    </p>
  )
}

function Fact({ label, children, wide }: { label: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <div className={cn("min-w-0 border-rule px-4 py-3 max-sm:border-t sm:border-l sm:first:border-l-0", wide && "sm:flex-[2_1_14rem]", !wide && "sm:flex-[1_1_7rem]")}>
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className="mt-1 text-sm text-ink [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

/** The archive's facts, then the import's three checks with their fingerprints and one Compare, as the Done page shows them. */
function Integrity({ report }: { report: ImportReport }) {
  const brand = useBrand()
  const sealed = report.crossing?.sealedAt
  return (
    <Section title="Integrity">
      <div className="overflow-hidden rounded-xl border border-rule-2 bg-bg">
        <dl className="flex flex-col sm:flex-row sm:flex-wrap">
          <Fact
            wide
            label={
              <span className="inline-flex items-center gap-1">
                <Archive aria-hidden="true" className="size-3.5" />
                Archive
              </span>
            }
          >
            <span className="font-mono text-xs">{report.file}</span>
          </Fact>
          {report.archive.size === undefined ? null : (
            <Fact label="Size">
              <b className="font-semibold tabular-nums">{formatBytes(report.archive.size)}</b>
            </Fact>
          )}
          {sealed ? (
            <Fact label="Sealed">
              <span className="font-semibold">{whenWords(sealed)}</span>
              <span className="block text-[13px] text-muted">{report.sealedBy ? `by sealift ${report.sealedBy} on ${brand.online}` : `on ${brand.online}`}</span>
            </Fact>
          ) : null}
          {report.review.cveDatabase ? (
            <Fact label="CVE database">
              <span className="font-semibold">{utcDay(report.review.cveDatabase)}</span>
            </Fact>
          ) : null}
          {report.importedBy ? (
            <Fact label="Imported">
              <span className="font-semibold">{`sealift ${report.importedBy}`}</span>
            </Fact>
          ) : null}
        </dl>
        <Checks publicKeySha256={report.checks.publicKeySha256} archiveSha256={report.archive.sha256 ?? ""} packages={{ checked: report.packages.inNexus, total: report.packages.total }} />
      </div>
    </Section>
  )
}

/**
 * An import's report, the same for every signed-in reader: who imported what and when, whether every package reached Nexus with
 * the known CVEs before and after, what stays and why, the changes, then the archive's integrity.
 */
export function Report({ report }: { report: ImportReport; viewer?: string }) {
  const project = report.crossing?.project
  const complete = report.outcome === "complete"
  const at = complete && report.endedAt ? report.endedAt : report.createdAt
  const figures = report.review.figures
  const signed = report.review.signed
  return (
    <article className="mx-auto w-full max-w-240">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-[28px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">
            {project ? crossingLabel(project, report.createdAt, [report.createdAt]) : <span className="font-mono text-[22px]">{report.file}</span>}
          </h1>
          <p className="mt-1 text-[15px] text-muted [overflow-wrap:anywhere]">
            {`${complete ? "Imported" : "Started"} ${whenWords(at)} by `}
            <span className="font-semibold text-ink">{report.importer}</span>
          </p>
        </div>
        <CopyControl text={reportAddress(location.origin, report.importer, report.id)} label="link" />
      </div>
      <Section title="Result">
        <div className="overflow-hidden rounded-xl border border-rule-2 bg-bg">
          <Band report={report} />
          {figures ? <Figures figures={figures} /> : null}
        </div>
        {signed && signed.left.length > 0 ? <CvesLeft left={signed.left} /> : null}
        {signed && signed.jumps.length > 0 ? <Jumps jumps={signed.jumps} /> : null}
        {signed && signed.yanked.length > 0 ? <Yanked yanked={signed.yanked} /> : null}
      </Section>
      {signed ? (
        <Section title="Changes" aside={<span className="text-[13px] text-muted">{`${COUNT.format(signed.updates.length + signed.kept.length + signed.unchanged + signed.jumps.reduce((n, j) => n + j.packages.length, 0))} direct dependencies`}</span>}>
          <Changes review={signed} />
        </Section>
      ) : null}
      <Integrity report={report} />
    </article>
  )
}
