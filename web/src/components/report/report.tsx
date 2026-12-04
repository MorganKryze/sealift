import { Archive, Shield } from "lucide-react"
import { useId, type ReactNode } from "react"

import { CopyControl } from "@/components/copy-control"
import { useBrand } from "@/components/frame/brand"
import { crossingLabel } from "@/components/import/archive-row"
import { Checks } from "@/components/import/sha-block"
import { Term } from "@/components/ui/term"
import type { ImportReport } from "@/import/api/queries"
import { cn, formatBytes } from "@/lib/utils"

import { Changes, CvesLeft, Jumps, NotInArchive, notReadOf, PackagesAdded, PeerConflicts, SignalsCarried, SignalsFigure, SeverityMark, Yanked } from "./report-lists"
import { allInNexus, Change, Fact, MissingPackages, Move, ResultBand, ReviewAbsent } from "./report-states"

export { allInNexus }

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

/**
 * The known CVEs before and after, in total and by severity, the packages the major jumps move, and the signals: one table, a
 * column per severity. The figures carry no count of signals, so without the signed review Signals reads Not recorded.
 */
function Figures({ figures, signals }: { figures: NonNullable<ImportReport["review"]["figures"]>; signals?: { checked: boolean; count: number; unread: number } }) {
  const after = figures.cvesAfter
  const unknown = (figures.cvesBefore[4] ?? 0) > 0 || (after?.[4] ?? 0) > 0
  const shown = SEVERITIES.filter((s) => s !== "unknown" || unknown)
  const th = "px-4 pt-3 pb-1 text-left align-bottom text-[13px] font-medium"
  const td = "px-4 pb-3 align-top"
  return (
    <div className="relative overflow-x-auto border-t border-rule">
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
            <th scope="col" className={cn(th, "border-l border-rule text-ink-2")}>
              <span className="inline-flex items-center gap-1">
                Signals
                <Term id="signals" />
              </span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td className={td}>
              <span className="grid gap-1">
                <Move before={sum(figures.cvesBefore)} after={after ? sum(after) : undefined} size="lead" />{" "}
                {after ? <Change before={sum(figures.cvesBefore)} after={sum(after)} className="mt-1" /> : <span className="text-[13px] text-muted">not checked together</span>}
              </span>
            </td>
            {shown.map((s) => {
              const i = SEVERITIES.indexOf(s)
              return (
                <td key={s} className={cn(td, "border-l border-rule")}>
                  <span className="grid gap-1">
                    <Move before={figures.cvesBefore[i] ?? 0} after={after ? (after[i] ?? 0) : undefined} size="figure" />
                    {after ? (
                      <>
                        {" "}
                        <Change before={figures.cvesBefore[i] ?? 0} after={after[i] ?? 0} className="mt-1" />
                      </>
                    ) : null}
                  </span>
                </td>
              )
            })}
            <td className={cn(td, "border-l border-rule text-[19px] font-semibold tabular-nums", figures.jumps > 0 ? "text-info" : "text-ink")}>{COUNT.format(figures.jumps)}</td>
            <td data-signals-figure className={cn(td, "border-l border-rule text-[19px] font-semibold tabular-nums")}>
              {signals ? <SignalsFigure {...signals} /> : <span className="text-[13px] font-normal text-muted">Not recorded</span>}
            </td>
          </tr>
        </tbody>
      </table>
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
            <Fact label={report.outcome === "refused" ? "Checked" : "Imported"}>
              <span className="font-semibold">{`sealift ${report.importedBy}`}</span>
            </Fact>
          ) : null}
        </dl>
        <Checks
          publicKeySha256={report.checks.publicKeySha256}
          archiveSha256={report.archive.sha256 ?? ""}
          receivedSha256={report.archive.receivedSha256}
          packages={{ checked: report.packages.inNexus, total: report.packages.total }}
          states={report.checks}
          cause={report.checks.refusal}
        />
      </div>
    </Section>
  )
}

/** The report's title: the crossing's name, else the archive's file name. */
export function reportName(report: ImportReport): string {
  const project = report.crossing?.project
  return project ? crossingLabel(project, report.createdAt, [report.createdAt]) : report.file
}

/**
 * An import's report, the same for every signed-in reader: who imported what and when, whether every package reached Nexus with
 * the known CVEs before and after, what stays and why, the changes, then the archive's integrity.
 */
export function Report({ report, viewer }: { report: ImportReport; viewer?: string }) {
  const project = report.crossing?.project
  const complete = report.outcome === "complete"
  const at = complete && report.endedAt ? report.endedAt : report.createdAt
  const figures = report.review.figures
  const signed = report.review.signed
  const count = (signed?.signals ?? []).reduce((n, s) => n + s.signals.length, 0)
  const unread = notReadOf(signed?.signals).length
  return (
    <article className="mx-auto w-full max-w-240">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-[28px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">
            {project ? reportName(report) : <span className="font-mono text-[22px]">{report.file}</span>}
          </h1>
          <p className="mt-1 text-[15px] text-muted [overflow-wrap:anywhere]">
            {`${complete ? "Imported" : "Started"} ${whenWords(at)} by `}
            <span className="font-semibold text-ink">{report.importer}</span>
          </p>
        </div>
        <CopyControl text={reportAddress(location.origin, report.importer, report.id)} label="link" named />
      </div>
      <Section title="Result">
        <div className="overflow-hidden rounded-xl border border-rule-2 bg-bg">
          <ResultBand report={report} viewer={viewer} />
          {figures ? <Figures figures={figures} signals={signed ? { checked: Boolean(signed.signalsChecked), count, unread } : undefined} /> : null}
          <ReviewAbsent review={report.review} />
        </div>
        {report.missing.length > 0 ? <MissingPackages missing={report.missing} ecosystem={report.ecosystem} /> : null}
        {signed?.missing && signed.missing.length > 0 ? <NotInArchive missing={signed.missing} /> : null}
        {signed && signed.left.length > 0 ? <CvesLeft left={signed.left} kept={signed.kept} /> : null}
        {signed && (count > 0 || unread > 0 || (signed.pins?.length ?? 0) > 0) ? <SignalsCarried signals={signed.signals} pins={signed.pins} ecosystem={report.ecosystem === "pip" ? "pip" : "npm"} /> : null}
        {signed && signed.jumps.length > 0 ? <Jumps jumps={signed.jumps} /> : null}
        {signed && signed.yanked.length > 0 ? <Yanked yanked={signed.yanked} /> : null}
        {signed?.peers && signed.peers.length > 0 ? <PeerConflicts peers={signed.peers} /> : null}
      </Section>
      {signed?.added && signed.added.length > 0 ? (
        <Section title="Packages added">
          <PackagesAdded added={signed.added} />
        </Section>
      ) : null}
      {signed ? (
        <Section title="Changes" aside={<span className="text-[13px] text-muted">{directLine(signed)}</span>}>
          <Changes review={signed} />
        </Section>
      ) : null}
      <Integrity report={report} />
    </article>
  )
}

/**
 * The direct dependencies the review covers, counted as the Review counts them: a dependency updated on its
 * line and kept from its next major, or jumping to more than one version, is one dependency.
 */
function directLine(signed: NonNullable<ImportReport["review"]["signed"]>): string {
  const names = new Set([...signed.updates.map((u) => u.name), ...signed.kept.map((k) => k.name), ...signed.jumps.flatMap((j) => j.packages.map((p) => p.name))])
  const n = names.size + signed.unchanged
  return `${COUNT.format(n)} ${n === 1 ? "direct dependency" : "direct dependencies"}`
}
