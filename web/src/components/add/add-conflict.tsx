import { Check, Plus, TriangleAlert } from "lucide-react"
import { useId } from "react"

import { edges } from "@/components/add/add-table"
import { Button } from "@/components/ui/button"
import { andList, otherChoiceWords, type Conflict } from "@/lib/addRows"
import { cn } from "@/lib/utils"

/**
 * A peer the project holds at a version the newest added packages refuse: what they need, the choice between the
 * project's version and theirs, and what the choice not taken would do.
 */
export function AddConflict({ conflict, keepProject, onChoose }: { conflict: Conflict; keepProject: boolean; onChoose(keepProject: boolean): void }) {
  const titleId = useId()
  const option = (keep: boolean, version: string) => (
    <button
      type="button"
      aria-pressed={keepProject === keep}
      onClick={() => {
        if (keepProject !== keep) onChoose(keep)
      }}
      className={cn(
        "inline-flex min-h-8 max-w-full flex-none items-center gap-1.5 rounded-md px-3 text-sm",
        keepProject === keep ? "bg-bg font-semibold text-ink shadow-sm" : "text-ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-sel",
      )}
    >
      {keepProject === keep ? <Check aria-hidden="true" className="size-3.5" /> : null}
      {conflict.peer} <span className="font-mono [overflow-wrap:anywhere]">{version}</span>
    </button>
  )
  const newest = conflict.packages.map((p) => `${p.name} ${p.newest}`)
  // "The newest" holds only when no package was looked up at an older version.
  const lead = conflict.packages.some((p) => p.named) ? "" : "The newest "
  return (
    <div role="group" aria-labelledby={titleId} className="tinted-warn flex items-start gap-3 px-4 py-3.5">
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4.5 flex-none text-warn" />
      <div className="min-w-0 flex-1">
        <p id={titleId} className="font-semibold text-ink [overflow-wrap:anywhere]">
          Conflict with {conflict.peer} <span className="font-mono">{conflict.projectVersion}</span>
        </p>
        {conflict.needed ? (
          <p className="mt-0.5 text-[13px] text-ink-2 [overflow-wrap:anywhere]">{`${lead}${andList(newest)} ${newest.length === 1 ? "needs" : "need"} ${conflict.peer} ${conflict.needed}.`}</p>
        ) : (
          <p className="mt-0.5 text-[13px] text-ink-2 [overflow-wrap:anywhere]">{`${lead}${andList(newest)} ${newest.length === 1 ? "asks" : "ask"} for ${conflict.peer} ${conflict.range}, which this instance does not accept yet.`}</p>
        )}
        {conflict.needed ? (
          <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-2">
            <span role="group" aria-label={`Version of ${conflict.peer}`} className="inline-flex flex-wrap gap-0.5 rounded-lg border border-rule-2 bg-hover p-0.5">
              {option(true, conflict.projectVersion)}
              {option(false, conflict.needed)}
            </span>
            <span className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{otherChoiceWords(conflict, keepProject)}</span>
          </div>
        ) : null}
      </div>
    </div>
  )
}

/** A peer that added packages ask for and the project lacks, in an amber row closed on its four sides, with Add. */
export function MissingPeerRow({ peer, version, askedBy, project, columns, onAdd }: { peer: string; version: string; askedBy: string[]; project?: string; columns: number; onAdd(): void }) {
  return (
    <tr data-tone="warn" className={edges("warn", true, true)}>
      <td className="px-3 py-2.5 align-middle font-semibold text-ink [overflow-wrap:anywhere]">
        <span className="inline-flex items-start gap-2">
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 flex-none text-warn" />
          {peer}
        </span>
      </td>
      <td className="px-3 py-2.5 align-middle font-mono font-semibold text-ink [overflow-wrap:anywhere]">{version || <span className="font-sans font-normal text-muted">Not available</span>}</td>
      <td colSpan={columns - 2} className="px-3 py-2.5 align-middle">
        <span className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <span className="text-ink-2 [overflow-wrap:anywhere]">
            <span className="font-medium text-ink">Peer dependency</span> {`of ${andList(askedBy)}; ${project ?? "the project"} has none.`}
          </span>
          <Button type="button" variant="outline" size="sm" className="max-sm:min-h-11" onClick={onAdd}>
            <Plus aria-hidden="true" />
            {`Add ${peer}`}
          </Button>
        </span>
      </td>
    </tr>
  )
}
