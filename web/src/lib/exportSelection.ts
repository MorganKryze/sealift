import type { DependencyResult, Export } from "@/api/projects"
import type { PinRow } from "@/lib/pipReview"
import { latestByDate } from "@/lib/utils"

/**
 * The selection an export sends: sealift's proposal for every dependency,
 * with the user's own picks on top. A stored empty list means "keep the
 * current version"; a missing entry means the user never touched it, so
 * the proposal stands. Review's confirm and an export's retry both send
 * this, so a retry never depends on what one browser happened to store.
 */
export function exportSelection(dependencies: DependencyResult[], stored: Record<string, string[]>): Record<string, string[]> {
  const selection: Record<string, string[]> = {}
  for (const dependency of dependencies) {
    const picks = stored[dependency.name]
    const picked = picks === undefined ? dependency.best || dependency.current : (picks[0] ?? dependency.current)
    if (picked !== dependency.current) {
      selection[dependency.name] = [picked]
    }
  }
  return selection
}

/**
 * The selection a pip export sends: each pin the chosen version moves off the version its file pins, at
 * the developer's pick or else the row's, and every pick of the developer's. A pick taken back to its
 * pinned version is named, since the server moves a pin the selection leaves out as the proposal does; a
 * pin nobody picked that stays is not, so an untouched proposal maps to the proposed set.
 */
export function pipSelection(rows: PinRow[], chosen: Record<string, string>): Record<string, string[]> {
  const selection: Record<string, string[]> = {}
  for (const row of rows) {
    const version = chosen[row.name] ?? row.to
    if (version !== row.from) selection[row.name] = [version]
  }
  for (const [name, version] of Object.entries(chosen)) selection[name] = [version]
  return selection
}

/**
 * The picks a done pip export sealed off the proposal, read from the pins its rewritten files moved, so a
 * Review opened again shows the set the archive holds. A pin the proposal moves that the export left out
 * kept its pinned version. An export known to have moved no pin, which writes no files, sealed every pin
 * as written. Empty when the export sealed the proposal, is not done, or its files are not known.
 */
export function sealedChoice(pins: { name: string; version: string; proposed?: string }[], sealed: Export | undefined, movedNone = false): Record<string, string> {
  if (sealed?.state !== "done") return {}
  const files = sealed.requirements?.files ?? (movedNone ? [] : undefined)
  if (!files) return {}
  const moved = new Map(files.flatMap((file) => file.pins.map((pin) => [normalized(pin.name), pin.to] as const)))
  const choice: Record<string, string> = {}
  for (const pin of pins) {
    const proposed = pin.proposed && pin.proposed !== pin.version ? pin.proposed : pin.version
    const to = moved.get(normalized(pin.name)) ?? pin.version
    if (to !== proposed) choice[pin.name] = to
  }
  return choice
}

/** The states of an export that stopped short of an archive. */
const STOPPED = new Set<Export["state"]>(["cancelled", "failed", "interrupted"])

/** A stopped export's selection, with when that export was asked for it. */
export interface Asked {
  createdAt: string
  selection: Record<string, string[]>
}

const latestOf = (exports: Export[] | undefined, analysisId: string) => latestByDate(exports?.filter((e) => e.analysisId === analysisId))

/** When the latest export of an analysis the page knows was asked for, whatever its state: a pick made now comes after it. */
export function latestExportAt(exports: Export[] | undefined, analysisId: string): string | undefined {
  return latestOf(exports, analysisId)?.createdAt
}

/**
 * The selection the latest export of an analysis was asked for, when that export stopped short of an
 * archive, so sealing again sends the same picks in any tab. Undefined once a later export is done or
 * running, and for a record written before exports kept their selection.
 */
export function askedSelection(exports: Export[] | undefined, analysisId: string): Asked | undefined {
  const latest = latestOf(exports, analysisId)
  if (!latest || !STOPPED.has(latest.state) || !latest.selection) return undefined
  return { createdAt: latest.createdAt, selection: latest.selection }
}

/** The picks an npm selection holds, in the stored form: a dependency it leaves out keeps its current version. */
export function pickedFrom(dependencies: DependencyResult[], selection: Record<string, string[]>): Record<string, string[]> {
  return Object.fromEntries(dependencies.map((d) => [d.name, selection[d.name] ?? []]))
}

/**
 * The picks off the proposal a pip selection holds. A pin the selection leaves out moves as the proposal
 * does, so it is no pick.
 */
export function askedChoice(pins: { name: string; version: string; proposed?: string }[], selection: Record<string, string[]>): Record<string, string> {
  const asked = new Map(Object.entries(selection).map(([name, versions]) => [normalized(name), versions[0]] as const))
  const choice: Record<string, string> = {}
  for (const pin of pins) {
    const proposed = pin.proposed && pin.proposed !== pin.version ? pin.proposed : pin.version
    const to = asked.get(normalized(pin.name)) ?? proposed
    if (to !== proposed) choice[pin.name] = to
  }
  return choice
}

/** A Python project name as PEP 503 compares it. */
const normalized = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-")
