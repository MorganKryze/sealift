import type { Problem } from "@/api/projects"
import { PreparationLink } from "@/components/problem-notice"
import { cn } from "@/lib/utils"

const TOOL_NAMES: Record<string, string> = {
  trivy: "Trivy",
  "trivy-db": "the CVE database",
  pnpm: "pnpm",
  uv: "uv",
  "signing-key": "the signing key",
}

/** "Waiting for Trivy and the CVE database." from a tools-missing problem's missing list. */
export function toolsWaitText(problem: Problem | null): string {
  const names = (problem?.missing ?? []).map((name) => TOOL_NAMES[name] ?? name)
  if (names.length === 0) return "Waiting for its tools."
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`
  return `Waiting for ${list}.`
}

/** The notice of a page that waits for the instance's tools: what it waits for, and where to follow it. */
export function ToolsWaitNotice({ problem, className }: { problem: Problem | null; className?: string }) {
  return (
    <div role="alert" className={cn("w-full rounded-lg border border-severity-critical/40 bg-severity-critical/5 p-4 text-left text-sm text-ink", className)}>
      <p className="font-medium">{toolsWaitText(problem)}</p>
      <PreparationLink />
    </div>
  )
}
