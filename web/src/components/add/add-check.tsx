import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { Ban, Box, CircleX, FlaskConical, FolderGit2, LoaderCircle, PackagePlus, PenLine, Plus, RotateCcw, RotateCw, TriangleAlert } from "lucide-react"
import { useEffect, useId, useRef, useState } from "react"

import { lookupPackage, queueAdd, type Lookup } from "@/api/adds"
import { ApiError } from "@/api/client"
import { getProject, listProjects } from "@/api/projects"
import { getInstance, getSettings } from "@/api/settings"
import { AddConflict, MissingPeerRow } from "@/components/add/add-conflict"
import { AddTable } from "@/components/add/add-table"
import { ProjectHead, ProjectPick } from "@/components/add/project-pick"
import { RefusedBlock } from "@/components/add/refused-block"
import { StepBar, stepBarStep } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { addNames, blockingWords, conflictsOf, MAX_ADD_PACKAGES, missingPeersOf, type AddRow, type Ecosystem } from "@/lib/addRows"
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

type Mode = "alone" | "project"

/**
 * Add's first step, Check. Each typed or pasted name becomes a row at once and is looked up on the deployment's
 * registry or index, against the chosen project's set for Add to a project; Analyse sends the versions Check took
 * and the moves of each conflict settled on the peer's version, and opens the crossing. With `from`, the rows of
 * that add come back, each looked up again.
 */
export function AddCheck({ project, from }: { project?: string; from?: string }) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const fieldId = useId()
  const field = useRef<HTMLInputElement>(null)
  // Set by a remove or a pick, whose button leaves the page: focus returns to the names field once it is enabled.
  const refocus = useRef(false)
  const reasonId = useId()
  const choiceId = useId()
  // Back to Check from an add reopens the way that add was made, once its project's answer tells which.
  const [modeChosen, setMode] = useState<Mode | undefined>(from ? undefined : project ? "project" : "alone")
  const [chosen, setChosen] = useState(project)
  const [alone, setAlone] = useState<Ecosystem>()
  // The conflicts settled on the peer's version the added packages need; every other one keeps the project's.
  const [taken, setTaken] = useState<Record<string, boolean>>({})
  // What a lookup reads when its answer arrives or it starts: the settled conflicts and the project it names.
  const takenRef = useRef(taken)
  const scope = useRef<string | undefined>(project && !from ? project : undefined)
  const [rows, setRows] = useState<AddRow[]>([])
  const [text, setText] = useState("")
  const [notAdded, setNotAdded] = useState(0)
  const [announced, setAnnounced] = useState("")
  const asked = useRef(new Map<string, AbortController>())

  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: getSettings })
  const projectQuery = useQuery({ queryKey: ["project", chosen], queryFn: () => getProject(chosen as string), enabled: Boolean(chosen) })
  const fromDoc = from ? projectQuery.data?.analyses?.find((analysis) => analysis.id === from)?.add : undefined
  const mode: Mode = modeChosen ?? (fromDoc && !fromDoc.alone ? "project" : "alone")
  const projectsQuery = useQuery({ queryKey: ["projects"], queryFn: () => listProjects(), enabled: mode === "project" && !chosen })
  const picked = mode === "project" ? projectQuery.data : undefined
  const scoped = mode === "project" ? chosen : undefined
  useEffect(() => {
    takenRef.current = taken
    scope.current = scoped
  }, [taken, scoped])
  const projectEcosystem: Ecosystem | undefined = projectQuery.data ? (projectQuery.data.ecosystem === "pip" ? "pip" : "npm") : undefined
  const ecosystem: Ecosystem = mode === "project" ? (projectEcosystem ?? "npm") : (alone ?? (from ? projectEcosystem : undefined) ?? "npm")
  const instanceQuery = useQuery({ queryKey: ["instance"], queryFn: getInstance, staleTime: Infinity, enabled: ecosystem === "pip" })
  const held = Object.fromEntries((picked?.analyses?.find((analysis) => analysis.result)?.result?.dependencies ?? []).map((dep) => [dep.name, dep.current]))

  // A newer question for a row stops the one before it, so a late answer never overwrites the newer one. A first
  // answer whose newest version refuses the project's peer is asked again at the release that takes it, unless
  // the developer typed a version or took the peer's version.
  function look(row: Pick<AddRow, "key" | "name" | "version" | "peers">, eco: Ecosystem, typed = Boolean(row.version)) {
    asked.current.get(row.key)?.abort()
    const controller = new AbortController()
    asked.current.set(row.key, controller)
    const settle = (state: AddRow["state"], lookup?: Lookup) => {
      if (controller.signal.aborted) return
      asked.current.delete(row.key)
      const peers = row.peers ?? (lookup?.tree?.peers.length ? lookup.tree.peers : undefined)
      const older = typed || row.peers ? undefined : lookup?.tree?.peers.find((p) => !takenRef.current[p.peer] && p.accepting && p.accepting !== lookup.version)?.accepting
      if (older) {
        setRows((now) => now.map((r) => (r.key === row.key ? { ...r, version: older, state: "looking-up", lookup: undefined, peers } : r)))
        look({ ...row, peers, version: older }, eco, true)
        return
      }
      setRows((now) => now.map((r) => (r.key === row.key ? { ...r, state, lookup, peers } : r)))
    }
    lookupPackage({ ecosystem: eco, ...(scope.current ? { project: scope.current } : {}), name: row.name, ...(row.version ? { version: row.version } : {}) }, controller.signal).then(
      (lookup) => settle(lookup.state, lookup),
      () => settle("not-available"),
    )
  }

  function again(row: Pick<AddRow, "key" | "name" | "peers">, version: string) {
    setRows((now) => now.map((r) => (r.key === row.key ? { ...r, version, state: "looking-up", lookup: undefined } : r)))
    look({ ...row, version }, ecosystem, true)
  }

  // `from` is the rows the names join: the page's, or those left once a refused row is replaced.
  function add(input: string, from = rows) {
    const next = addNames(from, input, ecosystem)
    const fresh = next.rows.filter((row) => !from.includes(row))
    setNotAdded(next.notAdded)
    if (fresh.length === 0) return
    setRows(next.rows)
    setAnnounced(`Looking up ${packages(fresh.length)}`)
    for (const row of fresh) look(row, ecosystem)
  }

  const restored = useRef(false)
  useEffect(() => {
    const doc = projectQuery.data?.analyses?.find((analysis) => analysis.id === from)?.add
    if (!doc || restored.current) return
    restored.current = true
    const eco = projectQuery.data?.ecosystem === "pip" ? "pip" : "npm"
    const restoredRows = addNames([], doc.packages.map((pin) => (eco === "pip" ? `${pin.name}==${pin.version}` : `${pin.name}@${pin.version}`)).join("\n"), eco).rows
    setRows(restoredRows)
    setAnnounced(`Looking up ${packages(restoredRows.length)}`)
    for (const row of restoredRows) look(row, eco)
    // The rows come back once, from the first answer that holds the add; `look` is recreated on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectQuery.data, from])

  useEffect(() => {
    const pending = asked.current
    return () => pending.forEach((controller) => controller.abort())
  }, [])

  function remove(key: string) {
    asked.current.get(key)?.abort()
    asked.current.delete(key)
    setRows((now) => now.filter((row) => row.key !== key))
    setNotAdded(0)
    refocus.current = true
  }

  const keyOf = (name: string) => rows.find((row) => (row.lookup?.name ?? row.name) === name)?.key

  function removeRefused(name: string) {
    const key = keyOf(name)
    if (key) remove(key)
  }

  // A refused pip release leaves for its binary package at the same version, looked up as a new row.
  function useInstead(name: string, alternative: string) {
    const row = rows.find((r) => (r.lookup?.name ?? r.name) === name)
    if (!row) return
    asked.current.get(row.key)?.abort()
    asked.current.delete(row.key)
    const version = row.lookup?.version ?? row.version
    const typed = version ? (ecosystem === "pip" ? `${alternative}==${version}` : `${alternative}@${version}`) : alternative
    add(typed, rows.filter((r) => r.key !== row.key))
  }

  function choose(key: string, version: string) {
    const row = rows.find((r) => r.key === key)
    if (row) again(row, version)
  }

  // Each package of the conflict is asked again at the release that takes the version chosen for the peer.
  function settle(peer: string, keepProject: boolean) {
    const conflict = conflicts.find((c) => c.peer === peer)
    setTaken((now) => ({ ...now, [peer]: !keepProject }))
    for (const pkg of conflict?.packages ?? []) {
      const row = rows.find((r) => (r.lookup?.name ?? r.name) === pkg.name)
      const version = keepProject ? (pkg.accepting ?? pkg.newest) : pkg.newest
      if (row && (row.lookup?.version ?? row.version) !== version) again(row, version)
    }
  }

  function switchMode(next: Mode) {
    setMode(next)
    setNotAdded(0)
    if (next === "alone") {
      setChosen(undefined)
      void navigate({ to: "/add", search: {}, replace: true })
    }
  }

  function pick(id: string) {
    setChosen(id)
    setTaken({})
    refocus.current = true
    void navigate({ to: "/add", search: { project: id }, replace: true })
  }

  const start = useMutation({
    mutationFn: () => {
      const moves = conflicts.filter((c) => taken[c.peer]).flatMap((c) => c.moves.map((m) => ({ name: m.name, version: m.to })))
      return queueAdd({
        ecosystem,
        ...(picked ? { project: picked.id } : {}),
        packages: rows.map((row) => ({ name: row.lookup?.name ?? row.name, version: row.lookup?.version ?? "" })),
        ...(moves.length > 0 ? { moves } : {}),
      })
    },
    onSuccess: ({ project: created }) => {
      queryClient.setQueryData(["project", created.id], created)
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
      void navigate({ to: "/crossings/$projectId", params: { projectId: created.id } })
    },
  })

  const conflicts = conflictsOf(rows, held)
  const missing = missingPeersOf(rows)
  const waiting = mode === "project" && !picked

  useEffect(() => {
    if (!refocus.current || waiting) return
    refocus.current = false
    field.current?.focus()
  })
  const refused = rows.filter((row) => row.state === "refused")
  const counted = rows.filter((row) => row.state !== "refused")
  const blocking = waiting ? "Choose a project first" : blockingWords(rows, missing.length)
  const refusedFirst = !waiting && refused.length > 0 && !blocking?.startsWith("Looking up")
  const reason = refusedFirst ? `${refused.length} ${refused.length === 1 ? "refused package" : "refused packages"} to remove first` : blocking
  const asking = counted.filter((row) => row.state !== "looking-up" && (row.lookup?.signals?.length ?? 0) > 0).length
  const target = settingsQuery.data?.target
  const pipTarget = instanceQuery.data?.policy.pipTarget
  const locked = rows.length > 0 || start.isPending
  const modeButton = (value: Mode, label: string, Icon: typeof Box) => (
    <button
      type="button"
      aria-pressed={mode === value}
      disabled={locked}
      aria-describedby={rows.length > 0 ? choiceId : undefined}
      onClick={() => {
        if (mode !== value) switchMode(value)
      }}
      className={cn(
        "inline-flex min-h-8 items-center gap-1.5 rounded-md px-3 text-sm",
        mode === value ? "bg-bg font-semibold text-ink shadow-sm" : "text-ink-2",
        "disabled:text-disabled",
        mode !== value && !locked && "[@media(hover:hover)_and_(pointer:fine)]:hover:bg-sel",
      )}
    >
      <Icon aria-hidden="true" className="size-4" />
      {label}
    </button>
  )

  return (
    <div className="animate-enter mx-auto flex w-full max-w-240 flex-1 flex-col px-5 py-9">
      <StepBar steps={STEPS} />
      <div className="mb-5">
        <h1 className="text-[28px] font-bold tracking-tight text-ink">Add packages</h1>
        {mode === "project" ? null : ecosystem === "npm" && target ? (
          <p className="mt-1 text-muted">
            Node <span className="figure text-ink-2">{target.node}</span> · {target.os} {target.cpu}
          </p>
        ) : ecosystem === "pip" && pipTarget ? (
          <p className="mt-1 text-muted">
            Python <span className="figure text-ink-2">{pipTarget.python}</span> · {pipTarget.os} {pipTarget.cpu} · glibc <span className="figure text-ink-2">{pipTarget.glibc}</span> <Term id="target" />
          </p>
        ) : null}
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2">
        <div role="group" aria-label="Add to" className="inline-flex flex-wrap rounded-lg border border-rule-2 bg-hover p-0.5">
          {modeButton("alone", "Add only", Box)}
          {modeButton("project", "Add to a project", FolderGit2)}
        </div>
        <span className="flex-1" />
        {rows.length > 0 ? (
          <span id={choiceId} className="text-[13px] text-muted">
            Remove every package to switch
          </span>
        ) : null}
        {mode === "alone" ? (
        <div role="group" aria-label="Ecosystem" className="inline-flex rounded-lg border border-rule-2 bg-hover p-0.5">
          {ECOSYSTEMS.map((eco) => (
            <button
              key={eco}
              type="button"
              aria-pressed={ecosystem === eco}
              disabled={locked}
              aria-describedby={rows.length > 0 ? choiceId : undefined}
              onClick={() => {
                setAlone(eco)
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
        ) : null}
      </div>

      {mode === "project" && !chosen ? (
        projectsQuery.isError ? (
          <div role="alert" className="tinted-bad mb-4 flex flex-wrap items-center gap-3 px-4 py-3">
            <CircleX aria-hidden="true" className="size-5 flex-none text-bad" />
            <p className="min-w-0 flex-1 text-sm font-semibold text-ink">Could not read the projects</p>
            <Button type="button" variant="outline" size="sm" onClick={() => void projectsQuery.refetch()}>
              <RotateCw aria-hidden="true" />
              Retry
            </Button>
          </div>
        ) : projectsQuery.data ? (
          <div className="mb-4">
            <ProjectPick projects={projectsQuery.data} onPick={pick} />
          </div>
        ) : (
          <p role="status" className="mb-4 inline-flex items-center gap-2 text-sm text-muted">
            <LoaderCircle aria-hidden="true" className="size-4 motion-safe:animate-spin" />
            Reading the projects
          </p>
        )
      ) : null}
      {picked ? (
        <div className="mb-4">
          <ProjectHead project={picked} locked={locked} reasonId={choiceId} onChange={() => setChosen(undefined)} />
        </div>
      ) : mode === "project" && chosen && projectQuery.isError ? (
        <div role="alert" className="tinted-bad mb-4 flex flex-wrap items-center gap-3 px-4 py-3">
          <CircleX aria-hidden="true" className="size-5 flex-none text-bad" />
          <p className="min-w-0 flex-1 text-sm font-semibold text-ink">Could not read the project</p>
          <Button type="button" variant="outline" size="sm" onClick={() => setChosen(undefined)}>
            Choose a project
          </Button>
        </div>
      ) : null}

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
              ref={field}
              disabled={waiting}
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
          <Button type="submit" variant="outline" size="page" disabled={waiting || text.trim() === ""}>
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
        {refused.length > 0 ? (
          <div className="border-t border-rule-2 p-3">
            <RefusedBlock rows={refused.flatMap((row) => (row.lookup ? [row.lookup] : []))} onRemove={removeRefused} onUse={useInstead} />
          </div>
        ) : null}
        {conflicts.length > 0 ? (
          <div className="grid gap-3 border-t border-rule-2 p-3">
            {conflicts.map((conflict) => (
              <AddConflict key={conflict.peer} conflict={conflict} keepProject={!taken[conflict.peer]} onChoose={(keep) => settle(conflict.peer, keep)} />
            ))}
          </div>
        ) : null}
        {counted.length > 0 ? (
          <div className="border-t border-rule-2 px-1 pb-1">
            <AddTable
              rows={counted}
              ecosystem={ecosystem}
              withProject={Boolean(picked)}
              onRemove={remove}
              onVersion={choose}
              after={(columns) =>
                missing.map((peer) => (
                  <MissingPeerRow key={peer.peer} {...peer} project={picked?.name} columns={columns} onAdd={() => add(peer.version ? `${peer.peer}@${peer.version}` : peer.peer)} />
                ))
              }
            />
          </div>
        ) : null}
      </div>
      <p role="status" className="sr-only">
        {rows.some((row) => row.state === "looking-up") ? announced : ""}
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
        {asking > 0 ? (
          <span className="inline-flex items-center gap-1.5 text-[13px] text-ink-2">
            <PenLine aria-hidden="true" className="size-4 text-warn" />
            {`${packages(asking)} ${asking === 1 ? "asks" : "ask"} a reason in Review`}
          </span>
        ) : null}
        {reason ? (
          <span id={reasonId} className="inline-flex items-center gap-1.5 text-[13px] text-muted">
            {refusedFirst ? <Ban aria-hidden="true" className="size-4 text-bad" /> : rows.length > 0 && !reason.startsWith("Looking up") ? <TriangleAlert aria-hidden="true" className="size-4 text-warn" /> : null}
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
