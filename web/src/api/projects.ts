import { ApiError, apiFetch, apiFetchProblem, send } from "./client"
import type { components } from "./schema"

export type Project = components["schemas"]["Project"]
export type ProjectSummary = components["schemas"]["ProjectSummary"]
export type Problem = components["schemas"]["Problem"]
export type Analysis = components["schemas"]["Analysis"]
export type Export = components["schemas"]["Export"]
export type AnalysisResult = components["schemas"]["AnalysisResult"]
export type DependencyResult = components["schemas"]["DependencyResult"]
export type Candidate = components["schemas"]["Candidate"]
export type Signal = components["schemas"]["Signal"]
export type Target = components["schemas"]["Target"]
export type ExportRequest = components["schemas"]["ExportRequest"]
export type ReviewCheck = components["schemas"]["ReviewCheck"]
export type ReasonNeed = components["schemas"]["ReasonNeed"]
export type Missing = components["schemas"]["Missing"]
export type MissingDependency = components["schemas"]["MissingDependency"]
export type PinRequest = components["schemas"]["PinRequest"]
export type PinChoice = components["schemas"]["PinChoice"]
export type PipSelection = components["schemas"]["PipSelection"]

/**
 * Lists projects, newest first. With manifestSha256, narrows to the
 * projects created from those exact bytes: the duplicate-session check.
 */
export function listProjects(manifestSha256?: string): Promise<ProjectSummary[]> {
  const query = manifestSha256 ? `?manifestSha256=${encodeURIComponent(manifestSha256)}` : ""
  return apiFetch<ProjectSummary[]>(`/projects${query}`)
}

export function getProject(projectId: string): Promise<Project> {
  return apiFetch<Project>(`/projects/${projectId}`)
}

/** Fetches the package.json a project was created from, as uploaded. */
export async function getProjectManifest(projectId: string): Promise<string> {
  const response = await send(`/api/projects/${projectId}/manifest`, undefined, (status, problem) => new ApiError(status, problem))
  return response.text()
}

/**
 * Fetches an analysis' full log as plain text. Not routed through apiFetch:
 * that helper always parses the response as JSON.
 */
export async function getAnalysisLog(projectId: string, analysisId: string): Promise<string> {
  const response = await send(`/api/projects/${projectId}/analyses/${analysisId}/log`, undefined, (status, problem) => new ApiError(status, problem))
  return response.text()
}

/**
 * Queues an analysis; with retry, without and pins, one that leaves out the dependencies the retried one found
 * missing, or holds the hidden dependencies it offered to pin, each with its reason.
 */
export function queueAnalysis(projectId: string, retry?: string, without?: string[], pins?: PinRequest[]): Promise<Analysis> {
  const query = retry ? `?retry=${encodeURIComponent(retry)}` : ""
  const body: components["schemas"]["QueueAnalysisRequest"] | undefined =
    retry && (without?.length || pins?.length) ? { ...(without?.length ? { without } : {}), ...(pins?.length ? { pins } : {}) } : undefined
  return apiFetch<Analysis>(`/projects/${projectId}/analyses${query}`, { method: "POST", ...(body ? { body: JSON.stringify(body) } : {}) })
}

/** Moves a pip project's target from the Python the page read to another; the platform and uv's version stay. */
export function setPipPython(projectId: string, current: string, python: string): Promise<Project> {
  return apiFetchProblem<Project>(`/projects/${projectId}/pip-target`, { method: "PUT", body: JSON.stringify({ python, current }) })
}

export function cancelAnalysis(projectId: string, analysisId: string): Promise<Analysis> {
  return apiFetch<Analysis>(`/projects/${projectId}/analyses/${analysisId}/cancel`, { method: "POST" })
}

export function queueExport(projectId: string, analysisId: string, body: ExportRequest): Promise<Export> {
  return apiFetchProblem<Export>(`/projects/${projectId}/analyses/${analysisId}/exports`, {
    method: "POST",
    body: JSON.stringify(body),
  })
}

/** What the export would say of body, through its own rules, without queueing anything. */
export function checkReview(projectId: string, analysisId: string, body: ExportRequest, signal?: AbortSignal): Promise<ReviewCheck> {
  return apiFetchProblem<ReviewCheck>(`/projects/${projectId}/analyses/${analysisId}/review-check`, {
    method: "POST",
    body: JSON.stringify(body),
    signal,
  })
}

/**
 * Asks the server to resolve the set a pip review's choices make, one version per pin; answers the kept
 * record, resolving, resolved or failed with uv's cause.
 */
export function resolveSelection(projectId: string, analysisId: string, selection: Record<string, string>): Promise<PipSelection> {
  return apiFetchProblem<PipSelection>(`/projects/${projectId}/analyses/${analysisId}/selections`, {
    method: "POST",
    body: JSON.stringify({ selection }),
  })
}

/** Reads a kept chosen set by its key, while it resolves and once it has. */
export function getSelection(projectId: string, analysisId: string, key: string): Promise<PipSelection> {
  return apiFetchProblem<PipSelection>(`/projects/${projectId}/analyses/${analysisId}/selections/${encodeURIComponent(key)}`)
}

export function getExport(projectId: string, exportId: string): Promise<Export> {
  return apiFetch<Export>(`/projects/${projectId}/exports/${exportId}`)
}

export function cancelExport(projectId: string, exportId: string): Promise<Export> {
  return apiFetch<Export>(`/projects/${projectId}/exports/${exportId}/cancel`, { method: "POST" })
}

/**
 * Thrown by createProject. Carries the parsed Problem Details body so the
 * caller can tell a validation failure (400, with an errors list) from any
 * other failure (title and detail only).
 */
export class ProjectUploadError extends Error {
  constructor(
    public readonly status: number,
    public readonly problem: Problem | null,
    /** The lines a 400 on requirements files names, each with its file, its line when it has one, the line as written and the reason. */
    public readonly requirements: RequirementsProblem[] = [],
  ) {
    super(problem?.detail ?? problem?.title ?? "Upload failed")
    this.name = "ProjectUploadError"
  }
}

/**
 * Posts the manifest as multipart/form-data. Not routed through apiFetch:
 * that helper always sets a JSON content type, which would strip the
 * multipart boundary the browser needs to add here.
 */
export async function createProject(file: File): Promise<Project> {
  const body = new FormData()
  body.append("manifest", file)

  const response = await send("/api/projects", { method: "POST", body }, (status, problem) => new ProjectUploadError(status, problem))

  return (await response.json()) as Project
}

/** One problem the server names in a requirements file: `line` and `text` are absent for a problem of the whole file. */
export interface RequirementsProblem {
  file: string
  line?: number
  text?: string
  reason: string
}

/**
 * Posts a pip project's name and its requirements files, one part per file under its own name. No target is
 * sent, so the deployment's applies. A 400 that lists problems carries them as requirements problems.
 */
export async function createPipProject(name: string, files: File[]): Promise<Project> {
  const body = new FormData()
  body.append("ecosystem", "pip")
  body.append("name", name)
  for (const file of files) body.append("requirements", file, file.name)

  const response = await send("/api/projects", { method: "POST", body }, (status, problem) => {
    const requirements = status === 400 ? (problem?.errors ?? []).map(({ field, line, value, reason }) => ({ file: field, line, text: value, reason })) : []
    return new ProjectUploadError(status, problem, requirements)
  })

  return (await response.json()) as Project
}

/** Deletes a project and everything under it; in ephemeral mode the server also empties its caches. */
export function deleteProject(projectId: string): Promise<void> {
  return apiFetchProblem<void>(`/projects/${projectId}`, { method: "DELETE" })
}
