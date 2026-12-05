import type { DependencyResult } from "@/api/projects"
import type { PinRow } from "@/lib/pipReview"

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
