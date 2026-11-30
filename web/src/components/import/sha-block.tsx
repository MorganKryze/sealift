import { CircleCheck, CircleDashed, CircleX, GitCompareArrows, ShieldCheck } from "lucide-react"
import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from "react"

import { compareFingerprint, Fingerprint, normalizeFingerprint } from "@/components/fingerprint/fingerprint"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { cn } from "@/lib/utils"

const COUNT = new Intl.NumberFormat("en-US")

/** What the record says of one check: an import of sealift 0.4.0 or earlier did not record it. */
export type CheckState = "passed" | "failed" | "not-checked" | "not-recorded"

type CheckStates = { signature: CheckState; archive: CheckState; packages: CheckState }

const PASSED: CheckStates = { signature: "passed", archive: "passed", packages: "passed" }

const STATE_WORDS: Record<CheckState, string> = { passed: "passed", failed: "failed", "not-checked": "not checked", "not-recorded": "not recorded" }

interface ChecksProps {
  /** The signing key's sha256 the attempt checked with; absent from a report of sealift 0.4. */
  publicKeySha256?: string
  /** The archive's sha256 the signed manifest names; empty when no manifest was read. */
  archiveSha256: string
  /** The packages whose sha512 matched the manifest, of all it lists. */
  packages: { checked: number; total: number }
  /** Each check's state; absent, all three passed, as on a complete import's page. */
  states?: CheckStates
  /** Why the import was refused, in the check's own words. */
  cause?: string
  /** The sha256 the import measured on the file it received; absent when it read none, as on a signature refusal. */
  receivedSha256?: string
}

type Candidate = { id: "key" | "archive"; name: string; label: string; value: string }

/** The pasted value against each fingerprint: the one it matches, else the closest, with the characters that differ. */
function compareAll(candidates: Candidate[], pasted: string) {
  const results = candidates.map((c) => ({ ...c, result: compareFingerprint(c.value, pasted) }))
  const matched = results.find((r) => r.result.state === "match")
  if (matched) return matched
  return results.reduce<(typeof results)[number] | undefined>((best, r) => (!best || r.result.differs.length < best.result.differs.length ? r : best), undefined)
}

function Marked({ value, marked }: { value: string; marked: Set<number> }) {
  return (
    <span data-testid="pasted-groups" className="flex min-w-0 flex-wrap gap-x-[1ch] gap-y-0.5 font-mono text-xs leading-5 text-ink">
      {(value.match(/.{1,8}/g) ?? []).map((group, g) => (
        <span key={g} className="whitespace-nowrap">
          {[...group].map((char, k) =>
            marked.has(g * 8 + k) ? (
              <mark key={k} className="rounded-sm bg-bad-tint font-semibold text-bad underline decoration-2 underline-offset-2">
                {char}
              </mark>
            ) : (
              <Fragment key={k}>{char}</Fragment>
            ),
          )}
        </span>
      ))}
    </span>
  )
}

function Row({ name, state, children }: { name: string; state: CheckState; children: ReactNode }) {
  const Icon = state === "passed" ? CircleCheck : state === "failed" ? CircleX : CircleDashed
  return (
    <li data-check={state} className="flex min-h-13 flex-wrap items-center gap-x-4 gap-y-2 border-t border-rule px-4 py-2.5">
      <Icon aria-hidden="true" className={cn("size-4 flex-none", state === "passed" ? "text-ok" : state === "failed" ? "text-bad" : "text-muted")} />
      <span className={cn("w-20 flex-none font-semibold", state === "failed" ? "text-bad" : "text-ink")}>{name}</span>{" "}
      {children}
    </li>
  )
}

/** The checks' states in words, in the order they come: "3 passed", "1 failed · 2 not checked". */
function summary(states: CheckStates): string {
  const all = [states.signature, states.archive, states.packages]
  return (["passed", "failed", "not-checked", "not-recorded"] as const)
    .filter((s) => all.includes(s))
    .map((s) => `${all.filter((x) => x === s).length} ${STATE_WORDS[s]}`)
    .join(" · ")
}

/**
 * An import's three checks, each with its state and the value it rests on, and one Compare field that answers for the archive's
 * sha256 and the signing key's: the browser compares what is pasted and sends nothing. On a refusal the archive's value is the
 * sha256 the import measured on the file it received, and Compare shows only when it measured one.
 */
export function Checks({ publicKeySha256, archiveSha256, packages, states = PASSED, cause, receivedSha256 }: ChecksProps) {
  const [open, setOpen] = useState(false)
  const [pasted, setPasted] = useState("")
  const field = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (open) field.current?.focus()
  }, [open])
  const fieldId = useId()
  const refused = cause !== undefined || states.signature === "failed" || states.archive === "failed"
  const received: Candidate | undefined = receivedSha256 ? { id: "archive", name: "the received file's sha256", label: "received file's sha256", value: receivedSha256 } : undefined
  const file: Candidate | undefined = refused || !archiveSha256 ? received : { id: "archive", name: "the archive's sha256", label: "archive's sha256", value: archiveSha256 }
  const candidates: Candidate[] = [
    ...(publicKeySha256 ? [{ id: "key" as const, name: "the signing key's sha256", label: "signing key's sha256", value: publicKeySha256 }] : []),
    ...(file ? [file] : []),
  ]
  const best = open ? compareAll(candidates, pasted) : undefined
  const state = best?.result.state ?? "empty"
  const matched = state === "match" ? best?.id : undefined
  const said =
    state === "match"
      ? `Matches ${best?.name}`
      : state === "differs" && best
        ? best.result.differs.length === 1
          ? `Does not match: 1 character differs, at position ${best.result.differs[0] + 1}`
          : `Does not match: ${best.result.differs.length} characters differ, the first at position ${best.result.differs[0] + 1}`
        : ""
  const print = (c: Candidate | undefined) =>
    c ? (
      <span data-matched={matched === c.id || undefined} className={cn("ml-auto inline-flex max-w-full min-w-0", matched === c.id && "[&>span>button:first-child]:border-ok [&>span>button:first-child]:ring-1 [&>span>button:first-child]:ring-ok")}>
        <Fingerprint value={c.value} label={c.label} />
      </span>
    ) : null
  const failedCheck = states.signature === "failed" ? "signature" : states.archive === "failed" ? "archive" : undefined
  const why = (check: "signature" | "archive", passed: ReactNode) => {
    const state = states[check]
    if (state === "passed") return <span className="text-sm text-ink-2">{passed}</span>
    if (state === "failed" && cause) return <span className="min-w-0 text-sm text-bad [overflow-wrap:anywhere]">{cause}</span>
    return <span className="text-sm text-muted">{STATE_WORDS[state]}</span>
  }
  const key = candidates.find((c) => c.id === "key")
  return (
    <section aria-labelledby={`${fieldId}-checks`}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-2 border-t border-rule bg-canvas px-4 py-2">
        <ShieldCheck aria-hidden="true" className="size-4 flex-none text-ink-2" />
        <h2 id={`${fieldId}-checks`} className="text-sm font-semibold text-ink">
          Checks <span className="font-normal text-muted">{`· ${summary(states)}`}</span>
        </h2>
        <Term id="checks" />
        {file ? (
          <Button id={`${fieldId}-compare`} type="button" variant="outline" size="sm" className="ml-auto" aria-expanded={open} aria-controls={fieldId} onClick={() => setOpen((was) => !was)}>
            <GitCompareArrows aria-hidden="true" />
            Compare
          </Button>
        ) : null}
      </div>
      {open && file ? (
        <div className="grid gap-2 border-t border-rule px-4 py-3">
          <label htmlFor={fieldId} className="text-[13px] font-semibold text-ink">
            Compare with the connected side
          </label>
          <span className="relative block">
            <input
              ref={field}
              id={fieldId}
              type="text"
              spellCheck={false}
              autoComplete="off"
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== "Escape") return
                setOpen(false)
                // The Button takes no ref, so its id finds it.
                document.getElementById(`${fieldId}-compare`)?.focus()
              }}
              className={cn("h-10 w-full rounded-lg border bg-bg pr-10 pl-3 font-mono text-xs text-ink", state === "match" ? "border-ok" : state === "differs" ? "border-bad" : "border-field")}
            />
            {state === "match" ? <CircleCheck aria-hidden="true" className="absolute top-1/2 right-3 size-4.5 -translate-y-1/2 text-ok" /> : null}
            {state === "differs" ? <CircleX aria-hidden="true" className="absolute top-1/2 right-3 size-4.5 -translate-y-1/2 text-bad" /> : null}
          </span>
          {state === "differs" && best ? <Marked value={normalizeFingerprint(pasted)} marked={new Set(best.result.differs)} /> : null}
          <div role="status" className="sr-only">
            {said || null}
          </div>
        </div>
      ) : null}
      {refused && cause && !failedCheck ? <p className="border-t border-rule px-4 py-2.5 text-sm text-bad [overflow-wrap:anywhere]">{cause}</p> : null}
      <ul>
        <Row name="Signature" state={states.signature}>
          {why("signature", "the key trusted here")}{" "}
          {print(key) ?? (states.signature === "passed" ? <span className="ml-auto text-sm text-muted">Not recorded</span> : null)}
        </Row>
        <Row name="Archive" state={states.archive}>
          {why("archive", "sha256 in the manifest")}
          {" "}
          {print(file)}
        </Row>
        <Row name="Packages" state={states.packages}>
          {states.packages === "passed" || states.packages === "failed" ? (
            <span className="text-sm text-ink-2">
              <b className="font-semibold text-ink tabular-nums">{`${COUNT.format(packages.checked)} of ${COUNT.format(packages.total)}`}</b> sha512 in the manifest
            </span>
          ) : (
            <span className="text-sm text-muted">{STATE_WORDS[states.packages]}</span>
          )}
        </Row>
      </ul>
    </section>
  )
}
