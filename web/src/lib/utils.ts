import { type ClassValue, clsx } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function latestByDate<T extends { createdAt: string }>(items: T[] | undefined): T | undefined {
  if (!items || items.length === 0) {
    return undefined
  }
  return [...items].sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())[0]
}

// Milliseconds a project query polls at while its last analysis or export
// is still queued or running: a fallback for whatever the job event
// stream's reconnect misses.
export const JOB_POLL_INTERVAL_MS = 2000

export function isJobActive(job?: { state: string }): boolean {
  return job?.state === "queued" || job?.state === "running"
}

export function formatDuration(ms: number) {
  const seconds = Math.round(ms / 1000)
  if (seconds < 60) {
    return `${seconds}s`
  }
  const minutes = Math.floor(seconds / 60)
  const remainingSeconds = seconds % 60
  return `${minutes}m ${remainingSeconds}s`
}

export function formatBytes(bytes: number) {
  if (bytes < 1024) {
    return `${bytes} B`
  }
  const units = ["KB", "MB", "GB", "TB"]
  let value = bytes / 1024
  let unitIndex = 0
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  return `${value.toFixed(1)} ${units[unitIndex]}`
}

export async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
}

// "today, 14:07" for a date on today's calendar day, otherwise a short date.
export function formatWhen(value: string): string {
  const date = new Date(value)
  const now = new Date()
  const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(date)
  if (date.toDateString() === now.toDateString()) {
    return `today, ${time}`
  }
  return date.toLocaleDateString(undefined, { day: "numeric", month: "short" }) + `, ${time}`
}

// "released 3 days ago" / "released 4 months ago" / "released 2 years ago",
// for a candidate's publication date in the review screen's reason line.
export function releasedAgo(value: string, now: Date = new Date()): string {
  const days = Math.round((now.getTime() - new Date(value).getTime()) / 86_400_000)
  if (days < 60) {
    return `released ${days} day${days === 1 ? "" : "s"} ago`
  }
  const months = Math.round(days / 30.4)
  if (months < 24) {
    return `released ${months} month${months === 1 ? "" : "s"} ago`
  }
  const years = Math.round(months / 12)
  return `released ${years} year${years === 1 ? "" : "s"} ago`
}

// Signal.name has no fixed enum in the schema, so identifiers are turned
// into labels generically (too-recent -> Too recent) instead of a lookup
// table that would drift from whatever the analyzer actually emits.
export function humanizeSignal(name: string) {
  const spaced = name.replace(/-/g, " ")
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}
