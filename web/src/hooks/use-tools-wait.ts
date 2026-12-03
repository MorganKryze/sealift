import { useEffect, useRef, useState, type RefObject } from "react"

import { ProblemError } from "@/api/client"

/** How often a page asks again while the instance prepares its tools. */
export const TOOLS_WAIT_MS = 5_000

/** Whether a request was refused because the instance still prepares its tools. */
export function toolsMissing(error: unknown): error is ProblemError {
  return error instanceof ProblemError && error.problem?.type === "tools-missing"
}

/** A query's refetchInterval that asks again only while the tools are missing. */
export function askWhileToolsMissing(query: { state: { error: unknown } }): number | false {
  return toolsMissing(query.state.error) ? TOOLS_WAIT_MS : false
}

interface CheckState {
  isError: boolean
  error: unknown
  data: unknown
  isPlaceholderData: boolean
}

/**
 * The tools-missing refusal the page waits on, or null. A re-ask of a request with no answer clears
 * its error while it runs, so the wait holds until an answer or another error. When the wait ends with
 * the focus lost to the page, the focus moves to heading.
 */
export function useToolsWait(check: CheckState, heading: RefObject<HTMLElement | null>): ProblemError | null {
  const [wait, setWait] = useState<ProblemError | null>(null)
  const waiting = check.isError ? (toolsMissing(check.error) ? check.error : null) : check.data && !check.isPlaceholderData ? null : wait
  if (waiting !== wait) setWait(waiting)
  const was = useRef(false)
  useEffect(() => {
    // The notice that held the focus is gone, so the focus would land on the page itself.
    if (was.current && !waiting && (document.activeElement === null || document.activeElement === document.body)) heading.current?.focus()
    was.current = waiting !== null
  }, [waiting, heading])
  return waiting
}
