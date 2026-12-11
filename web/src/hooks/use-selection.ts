import { useEffect, useState, type SetStateAction } from "react"

import type { Asked } from "@/lib/exportSelection"

type SelectionMap = Record<string, string[]>

function readStorage<T extends object>(key: string): T {
  try {
    const raw = sessionStorage.getItem(key)
    return raw ? (JSON.parse(raw) as T) : ({} as T)
  } catch {
    return {} as T
  }
}

function writeStorage(key: string, map: object) {
  try {
    sessionStorage.setItem(key, JSON.stringify(map))
  } catch {
    // sessionStorage unavailable (private mode, quota, disabled storage):
    // the map still works for this render, just not across a reload.
  }
}

/**
 * A map kept in sessionStorage under storageKey. A changed key re-reads
 * storage without the extra render an effect-based sync would cost:
 * adjusting state during render is the documented way to reset it from a
 * changed prop.
 */
function useStoredMap<T extends object>(storageKey: string) {
  const [loadedKey, setLoadedKey] = useState(storageKey)
  const [map, setMap] = useState<T>(() => readStorage<T>(storageKey))

  if (storageKey !== loadedKey) {
    setLoadedKey(storageKey)
    setMap(readStorage<T>(storageKey))
  }

  useEffect(() => {
    writeStorage(storageKey, map)
  }, [storageKey, map])

  return [map, setMap] as const
}

/** Whether at comes after since; a since that is missing or does not read marks nothing yet. */
function after(at: string | undefined, since: string | undefined): boolean {
  const time = Date.parse(at ?? "")
  const mark = Date.parse(since ?? "")
  return !Number.isNaN(time) && (Number.isNaN(mark) || time > mark)
}

/**
 * Holds the export selection (dependency name to the list of its chosen
 * versions) in sessionStorage, keyed by analysis, so it survives a
 * navigation to the export screen and back. known is when the latest
 * export of the analysis the page knows was asked for.
 */
export function useSelection(analysisId: string, known?: string) {
  const storageKey = `sealift:selection:${analysisId}`
  // When the latest export the tab's picks account for was asked for: the
  // stopped one they came from, or the latest the page knew at a hand pick.
  const asOfKey = `sealift:selection-as-of:${analysisId}`
  const [map, setMap] = useStoredMap<SelectionMap>(storageKey)

  /** The review screen's radio choice: one version selected, or none (current is kept). */
  function selected(dependency: string, current: string): string {
    return map[dependency]?.[0] ?? current
  }

  /**
   * Replaces whatever was picked for dependency with version, or clears it
   * when version is current. The pick comes after every export the page
   * knows, so the record of none of them replaces it.
   */
  function pick(dependency: string, version: string, current: string) {
    setMap((prev) => ({ ...prev, [dependency]: version === current ? [] : [version] }))
    if (after(known, readStorage<{ at?: string }>(asOfKey).at)) writeStorage(asOfKey, { at: known })
  }

  function seedDefaults(defaults: SelectionMap) {
    setMap((prev) => {
      let changed = false
      const next = { ...prev }
      for (const [dependency, versions] of Object.entries(defaults)) {
        if (next[dependency] === undefined) {
          next[dependency] = versions
          changed = true
        }
      }
      return changed ? next : prev
    })
  }

  /**
   * Replaces the stored picks with a stopped export's when that export was
   * asked for after every one the tab's picks account for: a seeded
   * proposal accounts for none, and an older record never replaces newer
   * picks.
   */
  function adopt(asked: Asked, picks: SelectionMap) {
    if (!after(asked.createdAt, readStorage<{ at?: string }>(asOfKey).at)) return
    // The picks go first: a reload between the two writes takes them again.
    writeStorage(storageKey, picks)
    writeStorage(asOfKey, { at: asked.createdAt })
    setMap(picks)
  }

  return { selected, pick, seedDefaults, adopt, selection: map }
}

/**
 * State a Review opens on: from the selection a stopped export of its
 * analysis was asked for, or else from opened. That export's record can
 * arrive after the page opened, since a cancel sends the page back before
 * the project reads again, so a record asked for later sets the state
 * again, and an older one never does. known is when the latest export of
 * the analysis the page knows was asked for. The setter it returns marks
 * a change of the developer's own, which the record of no export known
 * then replaces; the third entry sets the state without that mark.
 */
export function useAskedState<T>(asked: Asked | undefined, known: string | undefined, from: (selection: SelectionMap) => T, opened: () => T) {
  const [state, setState] = useState<T>(() => (asked ? from(asked.selection) : opened()))
  const [asOf, setAsOf] = useState(asked?.createdAt)
  if (asked && after(asked.createdAt, asOf)) {
    setAsOf(asked.createdAt)
    setState(from(asked.selection))
  }
  function change(next: SetStateAction<T>) {
    setAsOf((was) => (after(known, was) ? known : was))
    setState(next)
  }
  return [state, change, setState] as const
}

/**
 * Holds the reasons written for an analysis' export, keyed by reasonKey, in
 * sessionStorage beside the selection, so a retry of a failed export sends
 * them again. Nothing reaches the server before an export is queued.
 */
export function useReasons(analysisId: string) {
  const [reasons, setReasons] = useStoredMap<Record<string, string>>(`sealift:reasons:${analysisId}`)

  function setReason(key: string, text: string) {
    setReasons((prev) => ({ ...prev, [key]: text }))
  }

  return { reasons, setReason }
}
