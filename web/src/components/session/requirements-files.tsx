import { ArrowUpRight, Check, ChevronDown, ChevronRight, Download, FileCheck, FilePenLine, Info, List, TriangleAlert } from "lucide-react"
import { Fragment, useId, useState, type ReactNode } from "react"

import type { Export } from "@/api/projects"
import { VersionChange } from "@/components/session/review-panels"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { cn, formatWhen } from "@/lib/utils"

/** The requirements files a pip seal rewrote, as the export records them. */
export type RequirementsInfo = NonNullable<Export["requirements"]>
type Change = RequirementsInfo["files"][number]
type Pin = Change["pins"][number]

// Files open by default while their changed pins fit on a screen; past it, the first file only.
const OPEN_UP_TO = 15
const SHOWN = 10

const COUNT = new Intl.NumberFormat("en-GB")
const figure = (n: number) => <span className="figure text-ink">{COUNT.format(n)}</span>
const plural = (n: number, one: string, many: string) => (n === 1 ? one : many)
const sumPins = (files: Change[]) => files.reduce((total, f) => total + f.pins.length, 0)
const dropped = (f: Change) => f.pins.filter((p) => p.hashes === "dropped").length
const partial = (f: Change) => f.pins.filter((p) => p.hashes === "partial").length
const rewritten = (f: Change) => f.pins.some((p) => p.hashes === "rewritten" || p.hashes === "partial")

const route = (projectId: string, exportId: string) => `/api/projects/${encodeURIComponent(projectId)}/exports/${encodeURIComponent(exportId)}`
const pinKey = (file: string, p: Pin) => `${file}:${p.line}`

/**
 * Sealed's block for a pip seal's requirements files: each changed file with its moved pins, opening on their
 * lines as the new file writes them, a download per file and for all, and the unchanged files on one line.
 * None of its downloads opens Done, which waits for the archive.
 */
export function RequirementsFiles({ projectId, exportId, info }: { projectId: string; exportId: string; info: RequirementsInfo }) {
  const headId = useId()
  const files = info.files
  const pins = sumPins(files)
  const [open, setOpen] = useState<Set<string>>(() => new Set((pins <= OPEN_UP_TO ? files : files.slice(0, 1)).map((f) => f.name)))
  const [whole, setWhole] = useState<Set<string>>(new Set())
  const [written, setWritten] = useState<Set<string>>(new Set())

  if (files.length === 0) {
    return info.unchanged > 0 ? (
      <div className="mt-3 rounded-xl border border-rule">
        <Unchanged count={info.unchanged} />
      </div>
    ) : (
      <></>
    )
  }

  const flip = (set: (update: (was: Set<string>) => Set<string>) => void, key: string) =>
    set((was) => {
      const next = new Set(was)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  const shownOf = (f: Change) => (whole.has(f.name) ? f.pins : f.pins.slice(0, SHOWN))
  // The term's info button sits on the first Major jump the block shows.
  const firstJump = files.flatMap((f) => (open.has(f.name) ? shownOf(f).filter((p) => p.major).map((p) => pinKey(f.name, p)) : []))[0]
  const droppedFiles = files.filter((f) => dropped(f) > 0).length
  const base = route(projectId, exportId)

  return (
    <section aria-labelledby={headId} className="mt-3 overflow-hidden rounded-xl border border-rule">
      <div className="flex flex-wrap items-center gap-3 border-b border-rule bg-canvas px-4 py-2.5">
        <FilePenLine aria-hidden="true" className="mt-1 size-4 flex-none self-start text-ink-2" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h2 id={headId} className="text-[15px] font-semibold text-ink">
              Update your requirements files
            </h2>
            {droppedFiles > 0 ? (
              <HashChip tone="warn">
                dropped in {figure(droppedFiles)} {plural(droppedFiles, "file", "files")}
              </HashChip>
            ) : null}
          </div>
          <p className="text-[13px] text-muted">
            {figure(pins)} {plural(pins, "pin", "pins")} changed in {figure(files.length)} {plural(files.length, "file", "files")} · as read at Analyse {formatWhen(info.readAt)}
          </p>
        </div>
        <Button asChild variant="outline" size="sm">
          <a href={`${base}/requirements.zip`} download="requirements.zip">
            <Download aria-hidden="true" />
            Download {files.length} {plural(files.length, "file", "files")}
          </a>
        </Button>
      </div>
      {info.inArchive ? null : (
        <div className="border-b border-rule px-4 py-3">
          <p className="tinted-info flex gap-2 px-3 py-2 text-[13px] text-ink">
            <Info aria-hidden="true" className="mt-0.5 size-4 flex-none text-info" />
            <span>These files are not in the archive: they pass its 32 files or 4 MiB, or break a rule the import checks. Carry them from here.</span>
          </p>
        </div>
      )}
      <ul>
        {files.map((f) => (
          <FileItem
            key={f.name}
            file={f}
            href={`${base}/requirements/${encodeURIComponent(f.name)}`}
            open={open.has(f.name)}
            onToggle={() => flip(setOpen, f.name)}
            shown={shownOf(f)}
            whole={whole.has(f.name)}
            onWhole={() => flip(setWhole, f.name)}
            written={written}
            onWritten={(key) => flip(setWritten, key)}
            firstJump={firstJump}
          />
        ))}
        {info.unchanged > 0 ? (
          <li>
            <Unchanged count={info.unchanged} />
          </li>
        ) : null}
      </ul>
    </section>
  )
}

function Unchanged({ count }: { count: number }) {
  return (
    <div className="flex items-center gap-3 px-4 py-3">
      <FileCheck aria-hidden="true" className="size-4 flex-none text-muted" />
      <p className="text-[14px] text-ink-2">
        {figure(count)} requirements {plural(count, "file", "files")} unchanged
      </p>
    </div>
  )
}

/** A file name with a break offered after each separator, so a narrow row breaks it there before any letter. */
function breakable(name: string): ReactNode {
  return name.split(/(?<=[-_./])/).map((part, i) => (
    <Fragment key={i}>
      {i > 0 ? <wbr /> : null}
      {part}
    </Fragment>
  ))
}

function HashChip({ tone, children }: { tone: "ok" | "warn"; children: ReactNode }) {
  const Icon = tone === "ok" ? Check : TriangleAlert
  return (
    <span className={cn("inline-flex w-fit flex-none items-center gap-1.5 rounded-full px-2 py-0.5 text-[13px] font-medium whitespace-nowrap", tone === "ok" ? "tinted-ok text-ok" : "tinted-warn text-warn")}>
      <Icon aria-hidden="true" className="size-3.5 flex-none" />
      <span>
        <span className="font-mono">--hash</span> {children}
      </span>
    </span>
  )
}

interface FileItemProps {
  file: Change
  href: string
  open: boolean
  onToggle: () => void
  shown: Pin[]
  whole: boolean
  onWhole: () => void
  written: Set<string>
  onWritten: (key: string) => void
  firstJump: string | undefined
}

function FileItem({ file, href, open, onToggle, shown, whole, onWhole, written, onWritten, firstJump }: FileItemProps) {
  const bodyId = useId()
  const count = file.pins.length
  const off = dropped(file)
  const left = partial(file)
  // Each pin's lines are numbered in the new file: every earlier pin moved them by its lines written less its lines read.
  const starts = new Map<Pin, number>()
  let shift = 0
  for (const p of file.pins) {
    starts.set(p, p.line + shift)
    shift += p.after.length - p.before.length
  }
  return (
    <li className="relative border-b border-rule">
      <button type="button" aria-expanded={open} aria-controls={bodyId} onClick={onToggle} className="flex min-h-12 w-full items-center gap-3 px-4 py-2 text-left [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover">
        <FilePenLine aria-hidden="true" className="size-4 flex-none text-muted" />
        {/* The chip flows after the text and wraps under it on a narrow screen, so the name keeps the row's width. */}
        <span className="min-w-0 flex-1 text-[13px] text-muted [overflow-wrap:anywhere]">
          <span className="font-mono text-ink">{breakable(file.name)}</span> {figure(count)} {file.constraints ? plural(count, "constraint", "constraints") : plural(count, "pin", "pins")} changed
          {off > 0 ? <span className="ml-2 inline-block align-middle"><HashChip tone="warn">dropped</HashChip></span> : rewritten(file) ? <span className="ml-2 inline-block align-middle"><HashChip tone="ok">rewritten</HashChip></span> : null}
        </span>
        {/* Room for the download link, which sits over the row beside the chevron. */}
        <span aria-hidden="true" className="w-8 flex-none" />
        {open ? <ChevronDown aria-hidden="true" className="size-4 flex-none text-muted" /> : <ChevronRight aria-hidden="true" className="size-4 flex-none text-muted" />}
      </button>
      <a
        href={href}
        download={file.name}
        aria-label={`Download ${file.name}`}
        className="absolute top-2 right-11 grid size-8 place-items-center rounded-md text-ink-2 transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover [@media(hover:hover)_and_(pointer:fine)]:hover:text-ink"
      >
        <Download aria-hidden="true" className="size-4" />
      </a>
      {open ? (
        <div id={bodyId} role="region" aria-label={`Changed pins in ${file.name}`} className="px-4 pb-3">
          {off > 0 ? (
            <Band>
              <span className="font-mono">--hash</span> dropped on {figure(off)} {plural(off, "pin", "pins")}: the index listed no sha256 sealift could write for {plural(off, "its", "their")} new version. pip installs a file with hashes only when every pin has them, so add {plural(off, "its", "their")} hashes before you install.
            </Band>
          ) : null}
          {left > 0 ? (
            <Band>
              On {figure(left)} {plural(left, "pin", "pins")}, <span className="font-mono">--hash</span> leaves out a file the index listed with no sha256.
            </Band>
          ) : null}
          <table className="w-full table-fixed text-sm">
            <colgroup>
              <col className="w-12" />
              <col />
              <col />
              <col className="w-10" />
            </colgroup>
            <thead>
              <tr className="border-b border-rule text-left text-[12.5px] text-muted">
                <th scope="col" className="py-2 pr-3 font-medium">Line</th>
                <th scope="col" className="py-2 pr-3 font-medium">Package</th>
                <th scope="col" className="py-2 pr-3 font-medium">Version</th>
                <th scope="col" className="py-2">
                  <span className="sr-only">As written</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((p) => {
                const key = pinKey(file.name, p)
                const lines = written.has(key) && p.after.length > 0
                return (
                  <Fragment key={key}>
                    <PinRow pin={p} explain={key === firstJump} linesId={`${bodyId}-${p.line}`} lines={lines} onLines={p.after.length > 0 ? () => onWritten(key) : undefined} />
                    {lines ? (
                      <tr id={`${bodyId}-${p.line}`} className="border-b border-rule">
                        <td colSpan={4} className="pb-2">
                          <ol className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none]">
                            {p.after.map((text, i) => (
                              <li key={i} className="grid grid-cols-[3rem_1fr]">
                                <span className="text-muted">{(starts.get(p) ?? p.line) + i}</span>
                                <span className="whitespace-pre-wrap [overflow-wrap:anywhere]">{text}</span>
                              </li>
                            ))}
                          </ol>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
          {count > SHOWN ? (
            <Button type="button" variant="outline" size="sm" className="mt-3" aria-expanded={whole} onClick={onWhole}>
              <List aria-hidden="true" />
              {whole ? `Show the first ${SHOWN} changed pins` : `Show all ${COUNT.format(count)} changed pins`}
            </Button>
          ) : null}
        </div>
      ) : null}
    </li>
  )
}

function Band({ children }: { children: ReactNode }) {
  return (
    <p className="tinted-warn mt-3 flex gap-2 px-3 py-2 text-[13px] text-ink">
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 flex-none text-warn" />
      <span>{children}</span>
    </p>
  )
}

function PinRow({ pin, explain, linesId, lines, onLines }: { pin: Pin; explain: boolean; linesId: string; lines: boolean; onLines?: () => void }) {
  return (
    <tr className={cn("border-rule", lines ? null : "border-b")}>
      <td className="py-2 pr-3 align-top font-mono text-[12.5px] text-muted">{pin.line}</td>
      <td className="py-2 pr-3 align-top font-medium text-ink [overflow-wrap:anywhere]">{pin.name}</td>
      <td className="py-2 pr-3 align-top">
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <VersionChange before={pin.from} after={pin.to} />
          {pin.major ? (
            <span className="inline-flex items-center gap-1">
              <span className="tinted-info inline-flex items-center gap-1 px-2 py-0.5 text-[13px] font-medium whitespace-nowrap text-info">
                <ArrowUpRight aria-hidden="true" className="size-3.5 flex-none" />
                Major jump
              </span>
              {explain ? <Term id="major-jump" /> : null}
            </span>
          ) : null}
        </span>
      </td>
      <td className="py-1 text-right align-top">
        {onLines ? (
          <Button type="button" variant="ghost" size="icon" className="text-muted" aria-label={`Line ${pin.line} as written`} aria-expanded={lines} aria-controls={lines ? linesId : undefined} onClick={onLines}>
            {lines ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
          </Button>
        ) : null}
      </td>
    </tr>
  )
}
