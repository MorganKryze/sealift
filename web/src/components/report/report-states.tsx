import { Link } from "@tanstack/react-router"
import { ArrowDown, ArrowRight, ArrowUp, CircleAlert, CircleCheck, Clock, FileLock, LoaderCircle, PackageX, ScrollText, ShieldX, TriangleAlert, Unlink } from "lucide-react"
import { useId, type ReactNode } from "react"

import { currentMonth } from "@/components/audit/audit"
import { buttonVariants } from "@/components/ui/button"
import { useAudit, type ImportReport } from "@/import/api/queries"
import { causeOf, causeWords } from "@/import/lib/kinds"
import { outcomeWords } from "@/import/lib/outcome"
import { cn } from "@/lib/utils"

const COUNT = new Intl.NumberFormat("en-US")
const packagesWord = (n: number) => `${COUNT.format(n)} ${n === 1 ? "package" : "packages"}`

/** A change after minus before, as a pill: green down, red up, grey at 0. */
export function Change({ before, after, className }: { before: number; after: number; className?: string }) {
  const d = after - before
  const Icon = d < 0 ? ArrowDown : ArrowUp
  return (
    <span className={cn("inline-flex w-fit items-center gap-0.5 rounded-full border px-1 font-mono text-xs leading-5 font-semibold whitespace-nowrap", d < 0 ? "border-ok-line text-ok" : d > 0 ? "border-bad-line text-bad" : "border-rule-2 text-muted", className)}>
      {d === 0 ? null : <Icon aria-hidden="true" className="size-3" />}
      {d < 0 ? `−${COUNT.format(Math.abs(d))}` : d > 0 ? `+${COUNT.format(d)}` : "0"}
    </span>
  )
}

const MOVE_SIZES = {
  lead: { text: "gap-x-1.5 text-[34px] leading-none", arrow: "size-5" },
  figure: { text: "gap-x-1.5 text-[19px] leading-tight", arrow: "size-3.5" },
  total: { text: "gap-x-1 text-[19px] leading-tight", arrow: "size-3" },
  cell: { text: "gap-x-1 text-[15px] leading-tight", arrow: "size-3" },
}

/** Before and after, the after in weight 600; the arrow reads "to". Without an after, the before alone. */
export function Move({ before, after, size, className }: { before: number; after?: number; size: keyof typeof MOVE_SIZES; className?: string }) {
  const { text, arrow } = MOVE_SIZES[size]
  return (
    <span className={cn("inline-flex flex-wrap items-baseline tabular-nums", text, className)}>
      <span className="text-muted">{COUNT.format(before)}</span>
      {after === undefined ? null : (
        <>
          <ArrowRight aria-hidden="true" className={cn("self-center text-muted", arrow)} />
          <span className="sr-only"> to </span>
          <span className="font-semibold text-ink">{COUNT.format(after)}</span>
        </>
      )}
    </span>
  )
}

/** One fact of a ruled row: its label above, its value below. */
export function Fact({ label, children, wide }: { label: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <div className={cn("min-w-0 border-rule px-4 py-3 max-sm:border-t sm:border-l sm:first:border-l-0", wide && "sm:flex-[2_1_14rem]", !wide && "sm:flex-[1_1_7rem]")}>
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className="mt-1 text-sm text-ink [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

/** Whether every package of the import is in Nexus across its attempts: the one case the band turns green. */
export function allInNexus(report: ImportReport): boolean {
  return report.outcome === "complete" && report.packages.total > 0 && report.packages.inNexus === report.packages.total
}

type Tone = "ok" | "warn" | "bad" | "neutral"

const AMBER: Record<string, string> = { incomplete: "Not complete", complete: "Not complete", cancelled: "Cancelled", interrupted: "Interrupted" }

function toneOf(report: ImportReport): Tone {
  if (allInNexus(report)) return "ok"
  if (report.outcome === "refused") return "bad"
  return Object.hasOwn(AMBER, report.outcome) ? "warn" : "neutral"
}

const TONES: Record<Tone, { band: string; word: string }> = {
  ok: { band: "tinted-ok", word: "text-ok" },
  warn: { band: "tinted-warn", word: "text-warn" },
  bad: { band: "tinted-bad", word: "text-bad" },
  neutral: { band: "bg-canvas", word: "text-ink" },
}

const Dot = () => <span aria-hidden="true">·</span>

/**
 * What became of the import's packages, as one band: green when every package is in Nexus, amber with its word when some are not,
 * red when the import was refused, neutral while it is queued or running. Only the importer is offered the import's own page.
 */
export function ResultBand({ report, viewer }: { report: ImportReport; viewer?: string }) {
  const tone = toneOf(report)
  const { inNexus, total } = report.packages
  const repository = report.repository ? (
    <>
      {" "}
      <Dot /> <span className="font-mono text-xs text-ink-2 [overflow-wrap:anywhere]">{report.repository}</span>
    </>
  ) : null
  if (tone === "ok") {
    return (
      <p data-band data-tone={tone} className="tinted-ok flex flex-wrap items-center gap-x-1.5 gap-y-1 px-4 py-3 text-[15px]">
        <CircleCheck aria-hidden="true" className="mr-1 size-4.5 flex-none text-ok" />
        <span>
          <b className="font-semibold text-ink tabular-nums">{packagesWord(inNexus)}</b> in Nexus
        </span>
        {repository}
      </p>
    )
  }
  const running = report.outcome === "queued" || report.outcome === "running"
  const word = tone === "warn" ? AMBER[report.outcome] : tone === "bad" ? "Refused" : outcomeWords(report.outcome).label
  const Icon = tone === "warn" ? TriangleAlert : tone === "bad" ? ShieldX : report.outcome === "running" ? LoaderCircle : Clock
  const yours = viewer !== undefined && viewer === report.importer
  return (
    <div data-band data-tone={tone} className={cn("grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 px-4 py-3", TONES[tone].band)}>
      <Icon aria-hidden="true" className={cn("mt-1 size-5 flex-none", TONES[tone].word, report.outcome === "running" && "motion-safe:animate-spin")} />
      <span className="min-w-0">
        <span className={cn("block text-[22px] leading-tight font-semibold tracking-tight", TONES[tone].word)}>{word}</span>{" "}
        {tone === "bad" ? (
          <span className="mt-1 block text-[15px] text-ink-2">
            <b className="font-semibold text-ink tabular-nums">{packagesWord(0)}</b> published
          </span>
        ) : (
          <span className="mt-1 flex flex-wrap items-center gap-x-1.5 text-[15px] text-ink-2">
            <span>
              <b className="font-semibold text-ink tabular-nums">{`${COUNT.format(inNexus)} of ${packagesWord(total)}`}</b>
              {running ? " in Nexus so far" : " in Nexus"}
            </span>
            {repository}
            {yours ? (
              <>
                {" "}
                <Dot />{" "}
                <Link to="/imports/$importId" params={{ importId: report.id }} className="inline-flex min-h-8 items-center font-medium text-ink underline underline-offset-2">
                  Open the import
                </Link>
              </>
            ) : tone === "warn" ? (
              <>
                {" "}
                <Dot /> <span>only the importer can retry it</span>
              </>
            ) : null}
          </span>
        )}
      </span>
    </div>
  )
}

const UNREAD = "Known CVEs, updates, major jumps, reasons carried"

/** What Result says in place of the review's figures or lists when the record does not hold them, once; nothing for a kept review. */
export function ReviewAbsent({ review }: { review: ImportReport["review"] }) {
  const said: Record<string, [string, string] | undefined> = {
    "not-carried": ["Not carried by this archive", UNREAD],
    "not-recorded": ["Not recorded by this import", UNREAD],
    figures: ["Not recorded by this import", "CVEs left, major jumps, changes"],
    "kept-out": ["The signed review could not be read", review.problem ?? ""],
    "not-read": ["Not read", UNREAD],
    waiting: ["Not read yet", "The figures show once the signature verifies."],
  }
  const shown = said[review.state]
  if (!shown) return null
  const [title, detail] = shown
  return (
    <div className="flex gap-3 border-t border-rule px-4 py-3">
      <FileLock aria-hidden="true" className="mt-0.5 size-4.5 flex-none text-ink-2" />
      <p className="min-w-0">
        <span className="block font-semibold text-ink">{title}</span>{" "}
        <span className="mt-0.5 block text-sm text-muted [overflow-wrap:anywhere]">{detail}</span>
      </p>
    </div>
  )
}

/** The packages the import left out of Nexus, each with its cause in the import page's words, never Nexus's own. */
export function MissingPackages({ missing, ecosystem }: { missing: ImportReport["missing"]; ecosystem: "npm" | "pip" }) {
  const id = useId()
  const th = "px-4 py-2 text-left text-xs font-medium text-muted"
  return (
    <section aria-labelledby={id} className="mt-3 overflow-hidden rounded-xl border border-warn-line bg-bg">
      <div className="tinted-warn flex items-center gap-2 !rounded-none px-4 py-2.5">
        <PackageX aria-hidden="true" className="size-4 flex-none text-warn" />
        <h3 id={id} className="text-sm font-semibold text-ink">
          {`${packagesWord(missing.length)} not in Nexus`}
        </h3>
      </div>
      <table className="w-full table-fixed border-collapse">
        <thead>
          <tr className="border-t border-rule">
            <th scope="col" className={cn(th, "w-[55%]")}>
              Package
            </th>
            <th scope="col" className={cn(th, "border-l border-rule")}>
              Cause
            </th>
          </tr>
        </thead>
        <tbody>
          {missing.map((p) => {
            const words = causeWords(causeOf({ ...p, state: "failed", reason: "", note: "" }))
            return (
              <tr key={`${p.name}@${p.version}/${p.file}`} className="border-t border-rule">
                <td className="px-4 py-2.5 align-top text-sm [overflow-wrap:anywhere]">
                  <span className="font-semibold text-ink">{p.name}</span> <span className="font-mono text-xs text-ink-2">{p.version}</span>
                  {ecosystem === "pip" ? <span className="mt-0.5 block font-mono text-xs text-muted">{p.file}</span> : null}{" "}
                </td>
                <td className="border-l border-rule px-4 py-2.5 align-top">
                  <span className={cn("inline-flex items-center gap-1 rounded-full border px-2 text-xs leading-6 font-medium", words.tone === "failure" ? "border-bad-line text-bad" : "border-warn-line text-warn")}>
                    <CircleAlert aria-hidden="true" className="size-3.5 flex-none" />
                    {words.title}
                  </span>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </section>
  )
}

const lastPart = (address: string) => {
  const part = address.split("/").filter(Boolean).pop() ?? ""
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

/** The page for an address that names no import, unknown, removed or malformed alike: the id it read, what the instance holds, and the audit. */
export function ReportNotFound({ address }: { address: string }) {
  const audit = useAudit(currentMonth(new Date()))
  const held = audit.data
  const since = held?.oldest ? new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric" }).format(new Date(held.oldest)) : ""
  const searched = !held ? (audit.isError ? "Could not read the audit" : "Reading the audit") : held.total === 0 ? "No import yet" : `${COUNT.format(held.total)} ${held.total === 1 ? "import" : "imports"} since ${since}`
  return (
    <article className="mx-auto w-full max-w-240 overflow-hidden rounded-xl border border-rule-2 bg-bg">
      <div className="flex gap-3 bg-canvas px-5 py-4">
        <Unlink aria-hidden="true" className="mt-1.5 size-5 flex-none text-ink-2" />
        <div className="min-w-0">
          <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-ink">No import has this address</h1>
          <p className="mt-1 text-[15px] text-muted">The address is cut or mistyped, or the import was removed from this instance.</p>
        </div>
      </div>
      <div className="flex flex-col border-t border-rule sm:flex-row">
        <dl className="flex min-w-0 flex-1 flex-col sm:flex-row">
          <Fact label="Import in the address">
            <span className="font-mono text-[13px] font-semibold">{lastPart(address)}</span>
          </Fact>
          <Fact wide label="Searched">
            <span className={cn(held ? "font-semibold" : "text-muted")}>{searched}</span>
          </Fact>
        </dl>
        <div className="flex items-center border-rule px-4 py-3 max-sm:border-t sm:border-l">
          <Link to="/audit" className={buttonVariants({ size: "page" })}>
            <ScrollText aria-hidden="true" />
            Open the audit
          </Link>
        </div>
      </div>
    </article>
  )
}
