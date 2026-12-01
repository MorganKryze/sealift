import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { CircleX, FlaskConical, LoaderCircle, PackagePlus, Plus, RotateCcw, TriangleAlert } from "lucide-react"
import { useEffect, useId, useRef, useState } from "react"

import { lookupPackage, queueAdd, type Lookup } from "@/api/adds"
import { ApiError } from "@/api/client"
import { getProject } from "@/api/projects"
import { getInstance, getSettings } from "@/api/settings"
import { AddTable } from "@/components/add/add-table"
import { StepBar, stepBarStep } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { addNames, blockingWords, MAX_ADD_PACKAGES, type AddRow, type Ecosystem } from "@/lib/addRows"
import { cn } from "@/lib/utils"

const STEPS = [stepBarStep("drop", "available", true), stepBarStep("analysis", "upcoming", false), stepBarStep("review", "upcoming", false), stepBarStep("export", "upcoming", false)]
const ECOSYSTEMS: Ecosystem[] = ["npm", "pip"]

// The cause of a start the server did not take, in words; Retry is the action in every case.
function startCause(error: unknown): string {
  if (!(error instanceof ApiError) || error.status === 0 || error.status >= 502) return "No answer from this instance"
  if (error.status === 409) return "This project is busy with another job"
  return error.problem?.detail ? `This instance refused the add: ${error.problem.detail}` : `This instance refused the add (HTTP ${error.status})`
}

const packages = (n: number) => `${n} ${n === 1 ? "package" : "packages"}`

/**
 * Add's first step, Check. Each typed or pasted name becomes a row at once and is looked up on the deployment's
 * registry or index; Analyse sends the versions Check took and opens the crossing. With `from`, the rows of that
 * add come back, each looked up again.
 */
export function AddCheck({ project, from }: { project?: string; from?: string }) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const fieldId = useId()
  const reasonId = useId()
  const choiceId = useId()
  const [ecosystem, setEcosystem] = useState<Ecosystem>("npm")
  const [rows, setRows] = useState<AddRow[]>([])
  const [text, setText] = useState("")
  const [notAdded, setNotAdded] = useState(0)
  const [announced, setAnnounced] = useState("")
  const asked = useRef(new Map<string, AbortController>())

  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: getSettings })
  const instanceQuery = useQuery({ queryKey: ["instance"], queryFn: getInstance, staleTime: Infinity, enabled: ecosystem === "pip" })
  const fromQuery = useQuery({ queryKey: ["project", project], queryFn: () => getProject(project as string), enabled: Boolean(project && from) })

  // A newer question for a row stops the one before it, so a late answer never overwrites the newer one.
  function look(row: Pick<AddRow, "key" | "name" | "version">, eco: Ecosystem) {
    asked.current.get(row.key)?.abort()
    const controller = new AbortController()
    asked.current.set(row.key, controller)
    const settle = (state: AddRow["state"], lookup?: Lookup) => {
      if (controller.signal.aborted) return
      asked.current.delete(row.key)
      setRows((now) => now.map((r) => (r.key === row.key ? { ...r, state, lookup } : r)))
    }
    lookupPackage({ ecosystem: eco, name: row.name, ...(row.version ? { version: row.version } : {}) }, controller.signal).then(
      (lookup) => settle(lookup.state, lookup),
      () => settle("not-available"),
    )
  }

  function add(input: string) {
    const next = addNames(rows, input, ecosystem)
    const fresh = next.rows.filter((row) => !rows.includes(row))
    setNotAdded(next.notAdded)
    if (fresh.length === 0) return
    setRows(next.rows)
    setAnnounced(`Looking up ${packages(fresh.length)}`)
    for (const row of fresh) look(row, ecosystem)
  }

  const restored = useRef(false)
  useEffect(() => {
    const doc = fromQuery.data?.analyses?.find((analysis) => analysis.id === from)?.add
    if (!doc || restored.current) return
    restored.current = true
    const eco = fromQuery.data?.ecosystem === "pip" ? "pip" : "npm"
    const restoredRows = addNames([], doc.packages.map((pin) => (eco === "pip" ? `${pin.name}==${pin.version}` : `${pin.name}@${pin.version}`)).join("\n"), eco).rows
    setEcosystem(eco)
    setRows(restoredRows)
    setAnnounced(`Looking up ${packages(restoredRows.length)}`)
    for (const row of restoredRows) look(row, eco)
  }, [fromQuery.data, from])

  useEffect(() => {
    const pending = asked.current
    return () => pending.forEach((controller) => controller.abort())
  }, [])

  function remove(key: string) {
    asked.current.get(key)?.abort()
    asked.current.delete(key)
    setRows((now) => now.filter((row) => row.key !== key))
    setNotAdded(0)
  }

  function choose(key: string, version: string) {
    const row = rows.find((r) => r.key === key)
    if (!row) return
    setRows((now) => now.map((r) => (r.key === key ? { ...r, version, state: "looking-up", lookup: undefined } : r)))
    look({ key, name: row.name, version }, ecosystem)
  }

  const start = useMutation({
    mutationFn: () => queueAdd({ ecosystem, packages: rows.map((row) => ({ name: row.lookup?.name ?? row.name, version: row.lookup?.version ?? "" })) }),
    onSuccess: ({ project: created }) => {
      queryClient.setQueryData(["project", created.id], created)
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
      void navigate({ to: "/crossings/$projectId", params: { projectId: created.id } })
    },
  })

  const reason = blockingWords(rows, 0)
  const target = settingsQuery.data?.target
  const pipTarget = instanceQuery.data?.policy.pipTarget
  const locked = rows.length > 0 || start.isPending

  return (
    <div className="animate-enter mx-auto flex w-full max-w-240 flex-1 flex-col px-5 py-9">
      <StepBar steps={STEPS} />
      <div className="mb-5">
        <h1 className="text-[28px] font-bold tracking-tight text-ink">Add packages</h1>
        {ecosystem === "npm" && target ? (
          <p className="mt-1 text-muted">
            Node <span className="figure text-ink-2">{target.node}</span> · {target.os} {target.cpu}
          </p>
        ) : ecosystem === "pip" && pipTarget ? (
          <p className="mt-1 text-muted">
            Python <span className="figure text-ink-2">{pipTarget.python}</span> · {pipTarget.os} {pipTarget.cpu} · glibc <span className="figure text-ink-2">{pipTarget.glibc}</span> <Term id="target" />
          </p>
        ) : null}
      </div>

      <div className="mb-4 flex flex-wrap items-center justify-end gap-x-3 gap-y-2">
        {rows.length > 0 ? (
          <span id={choiceId} className="text-[13px] text-muted">
            Remove every package to switch
          </span>
        ) : null}
        <div role="group" aria-label="Ecosystem" className="inline-flex rounded-lg border border-rule-2 bg-hover p-0.5">
          {ECOSYSTEMS.map((eco) => (
            <button
              key={eco}
              type="button"
              aria-pressed={ecosystem === eco}
              disabled={locked}
              aria-describedby={rows.length > 0 ? choiceId : undefined}
              onClick={() => {
                setEcosystem(eco)
                setNotAdded(0)
              }}
              className={cn(
                "inline-flex min-h-8 min-w-14 items-center justify-center rounded-md px-3 text-sm",
                ecosystem === eco ? "bg-bg font-semibold text-ink shadow-sm" : "text-ink-2",
                "disabled:text-disabled",
                ecosystem !== eco && !locked && "[@media(hover:hover)_and_(pointer:fine)]:hover:bg-sel",
              )}
            >
              {eco}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-rule-2 bg-card">
        <form
          className="flex flex-wrap items-center gap-3 p-4"
          onSubmit={(event) => {
            event.preventDefault()
            if (text.trim() === "") return
            add(text)
            setText("")
          }}
        >
          <label htmlFor={fieldId} className="sr-only">
            Package names
          </label>
          <span className="relative min-w-0 flex-1">
            <PackagePlus aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted" />
            <input
              id={fieldId}
              value={text}
              autoFocus
              autoComplete="off"
              spellCheck={false}
              placeholder="Type a package name, or paste a list"
              onChange={(event) => setText(event.target.value)}
              onKeyDown={(event) => {
                if (event.key !== "Enter") return
                event.preventDefault()
                if (text.trim() === "") return
                add(text)
                setText("")
              }}
              onPaste={(event) => {
                const pasted = event.clipboardData.getData("text")
                // A list arrives as rows at once; a single name lands in the field to be checked first.
                if (!/[\s,]/.test(pasted.trim())) return
                event.preventDefault()
                add(pasted)
              }}
              className="h-11 w-full min-w-0 rounded-lg border border-field bg-bg pr-3 pl-9 text-[15px] text-ink placeholder:text-muted focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink"
            />
          </span>
          <Button type="submit" variant="outline" size="page" disabled={text.trim() === ""}>
            <Plus aria-hidden="true" />
            Add
          </Button>
        </form>
        {notAdded > 0 ? (
          <p role="alert" className="mx-4 mb-3 inline-flex items-center gap-1.5 text-[13px] text-warn">
            <TriangleAlert aria-hidden="true" className="size-4" />
            {`${packages(notAdded)} not added: an add holds at most ${MAX_ADD_PACKAGES}.`}
          </p>
        ) : null}
        {rows.length > 0 ? (
          <div className="border-t border-rule-2 px-1 pb-1">
            <AddTable rows={rows} ecosystem={ecosystem} withProject={false} onRemove={remove} onVersion={choose} />
          </div>
        ) : null}
      </div>
      <p role="status" className="sr-only">
        {announced}
      </p>

      {start.isError ? (
        <div role="alert" className="tinted-bad animate-enter mt-5 flex flex-wrap items-center gap-3 px-4 py-3">
          <CircleX aria-hidden="true" className="size-5 flex-none text-bad" />
          <div className="min-w-0 flex-1">
            <p className="font-semibold text-ink">Analysis did not start</p>
            <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{`${startCause(start.error)}; your packages are still here.`}</p>
          </div>
          <Button type="button" size="page" onClick={() => start.mutate()}>
            <RotateCcw aria-hidden="true" />
            Retry
          </Button>
        </div>
      ) : null}

      <div className="mt-7 flex flex-wrap items-center justify-end gap-x-4 gap-y-2">
        {reason ? (
          <span id={reasonId} className="inline-flex items-center gap-1.5 text-[13px] text-muted">
            {rows.length > 0 && !reason.startsWith("Looking up") ? <TriangleAlert aria-hidden="true" className="size-4 text-warn" /> : null}
            {reason}
          </span>
        ) : null}
        <Button
          type="button"
          size="page"
          aria-disabled={reason ? true : undefined}
          aria-describedby={reason ? reasonId : undefined}
          aria-busy={start.isPending ? true : undefined}
          onClick={() => {
            if (!reason && !start.isPending) start.mutate()
          }}
        >
          {start.isPending ? <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" /> : <FlaskConical aria-hidden="true" />}
          {start.isPending ? "Starting" : "Analyse"}
        </Button>
      </div>
    </div>
  )
}
