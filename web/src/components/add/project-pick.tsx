import { Link } from "@tanstack/react-router"
import { ChevronsUpDown, FolderGit2, ShieldCheck, Upload } from "lucide-react"

import type { Project, ProjectSummary } from "@/api/projects"
import { EcosystemChip } from "@/components/projects/projects-list"
import { Button } from "@/components/ui/button"
import { packageCount, projectsByLatestCrossing } from "@/lib/addRows"
import { crossingDay } from "@/lib/crossings"
import { cn } from "@/lib/utils"

const COUNT = new Intl.NumberFormat("en-US")
const ROW = "md:grid md:grid-cols-[minmax(0,1fr)_3.5rem_8rem_10rem] md:gap-x-4"

const Packages = ({ n }: { n: number }) => (
  <span className="text-muted">
    <span className="figure text-ink">{COUNT.format(n)}</span> {n === 1 ? "package" : "packages"}
  </span>
)

/** Every project the instance keeps, latest crossing first, in a block that scrolls; a press chooses one. */
export function ProjectPick({ projects, onPick }: { projects: ProjectSummary[]; onPick(id: string): void }) {
  const ordered = projectsByLatestCrossing(projects)
  return (
    <div className="rounded-lg border border-rule-2 bg-card">
      <div className="flex items-center gap-3 border-b border-rule-2 px-4 py-3">
        <span className="grid size-10 flex-none place-items-center rounded-lg bg-hover text-ink-2">
          <FolderGit2 aria-hidden="true" className="size-4.5" />
        </span>
        <p className="font-semibold text-ink">Choose a project</p>
      </div>
      {ordered.length === 0 ? (
        <p className="px-4 py-3 text-sm text-muted">No project yet: a project appears here after its first Update.</p>
      ) : (
        <>
          <p className="border-b border-rule px-4 py-2 text-[13px] text-muted">
            <span className="figure text-ink">{COUNT.format(ordered.length)}</span> {ordered.length === 1 ? "project" : "projects"} · latest crossing first
          </p>
          <div data-scroll className="max-h-[24.5rem] overflow-y-auto overscroll-contain">
            <ul aria-label="Projects" className="flex flex-col">
              {ordered.map((project) => {
                const count = packageCount(project.lastAnalysis)
                return (
                  <li key={project.id} className="border-b border-rule last:border-b-0">
                    <button
                      type="button"
                      onClick={() => onPick(project.id)}
                      className={cn(
                        "flex min-h-11 w-full flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-left text-sm transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover",
                        ROW,
                      )}
                    >
                      <span className="basis-full font-semibold text-ink [overflow-wrap:anywhere] md:basis-auto">{project.name}</span>
                      <EcosystemChip ecosystem={project.ecosystem} />
                      {project.lastAnalysis ? (
                        <>
                          {count !== undefined ? <Packages n={count} /> : <span />}
                          <span className="text-muted">
                            last crossing <span className="figure text-ink">{crossingDay(project.lastAnalysis.createdAt)}</span>
                          </span>
                        </>
                      ) : (
                        <span className="text-muted md:col-span-2">No crossing yet</span>
                      )}
                    </button>
                  </li>
                )
              })}
            </ul>
          </div>
        </>
      )}
    </div>
  )
}

/** The chosen project: its name, the set its latest crossing read and its target, the Compliant chip and Replace. */
export function ProjectHead({ project, locked, reasonId, onChange }: { project: Project; locked: boolean; reasonId?: string; onChange(): void }) {
  const latest = project.analyses?.[0]
  const count = packageCount(latest)
  const files = project.ecosystem === "pip" ? "requirements files" : "package.json"
  const target =
    project.ecosystem === "pip" && project.pipTarget ? (
      <>
        Python <span className="figure text-ink">{project.pipTarget.python}</span> · {project.pipTarget.os} {project.pipTarget.cpu}
      </>
    ) : project.target ? (
      <>
        Node <span className="figure text-ink">{project.target.node}</span> · {project.target.os} {project.target.cpu}
      </>
    ) : null
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2.5 rounded-lg border border-rule-2 bg-card px-4 py-3.5">
      <span className="grid size-10 flex-none place-items-center rounded-lg bg-hover text-ink-2">
        <FolderGit2 aria-hidden="true" className="size-4.5" />
      </span>
      <div className="min-w-0 flex-1">
        <span className="inline-flex max-w-full items-center gap-1">
          <h2 className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{project.name}</h2>
          <Button type="button" variant="ghost" size="icon" className="flex-none" aria-label="Choose another project" aria-describedby={locked ? reasonId : undefined} disabled={locked} onClick={onChange}>
            <ChevronsUpDown aria-hidden="true" />
          </Button>
        </span>
        <p className="text-[13px] text-muted">
          {count !== undefined ? (
            <>
              <span className="figure text-ink">{COUNT.format(count)}</span> {count === 1 ? "package" : "packages"} ·{" "}
            </>
          ) : null}
          {latest ? (
            <>
              {files} of <span className="figure text-ink">{crossingDay(latest.createdAt)}</span>
            </>
          ) : (
            "No crossing yet"
          )}
          {target ? <> · {target}</> : null}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="tinted-ok inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[13px] font-medium text-ok">
          <ShieldCheck aria-hidden="true" className="size-4" />
          Compliant
        </span>
        <Button variant="ghost" size="sm" asChild>
          <Link to="/update" search={{ from: project.id }}>
            <Upload aria-hidden="true" />
            Replace
          </Link>
        </Button>
      </div>
    </div>
  )
}
