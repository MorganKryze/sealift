import { useQuery } from "@tanstack/react-query"

import { ApiError, send } from "@/api/client"
import type { Export, Problem } from "@/api/projects"

/** What a done pip export's rewritten files are known to be. */
export type MovedPins = { state: "off" } | { state: "reading" } | { state: "none" } | { state: "files" } | { state: "unread"; error: ApiError }

/**
 * Whether a done pip export moved any pin when it carries no requirements record. An export that moved none
 * writes no record, and neither does one whose record did not read, so the zip's route answers: its 404 means
 * nothing was rewritten, any other failure carries the cause to show. Sealed and Review share this answer.
 */
export function useMovedPins(projectId: string, exported: Export | undefined, enabled: boolean): MovedPins {
  const probe = Boolean(enabled && exported && exported.state === "done" && !exported.requirements)
  const zip = useQuery({
    queryKey: ["requirements-zip", projectId, exported?.id],
    queryFn: async (): Promise<"none" | "files"> => {
      try {
        await send(`/api/projects/${encodeURIComponent(projectId)}/exports/${encodeURIComponent(exported?.id ?? "")}/requirements.zip`, undefined, (status, problem) => new ApiError(status, problem))
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return "none"
        throw error
      }
      return "files"
    },
    enabled: probe,
    retry: false,
    staleTime: Infinity,
  })
  if (!probe) return { state: "off" }
  if (zip.error instanceof ApiError) return { state: "unread", error: zip.error }
  if (zip.error) return { state: "unread", error: new ApiError(0, { title: zip.error.message } as Problem) }
  if (!zip.isSuccess) return { state: "reading" }
  return { state: zip.data }
}
