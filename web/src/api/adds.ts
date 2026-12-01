import { apiFetch } from "./client"
import type { components } from "./schema"

export type Lookup = components["schemas"]["Lookup"]
export type AddRequest = components["schemas"]["AddRequest"]
export type LookupCve = components["schemas"]["Cve"]

/** Looks one package up on the deployment's registry or index; the answer's state says what was found. */
export function lookupPackage(body: components["schemas"]["LookupRequest"], signal?: AbortSignal): Promise<Lookup> {
  return apiFetch<Lookup>("/lookups", { method: "POST", body: JSON.stringify(body), signal })
}

/** Queues the analysis of an add: a new project for an add alone, else the named one. */
export function queueAdd(body: AddRequest): Promise<components["schemas"]["AddAnswer"]> {
  return apiFetch<components["schemas"]["AddAnswer"]>("/adds", { method: "POST", body: JSON.stringify(body) })
}
