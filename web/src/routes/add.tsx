import { createFileRoute } from "@tanstack/react-router"

import { AddCheck } from "@/components/add/add-check"

const text = (value: unknown) => (typeof value === "string" && value.trim() !== "" ? value : undefined)

// `project` names the project an add belongs to, `from` the add whose rows come back; any other search is dropped.
export const Route = createFileRoute("/add")({
  validateSearch: (search: Record<string, unknown>): { project?: string; from?: string } => {
    const project = text(search.project)
    const from = text(search.from)
    return { ...(project ? { project } : {}), ...(from ? { from } : {}) }
  },
  component: AddRoute,
})

function AddRoute() {
  const { project, from } = Route.useSearch()
  return <AddCheck project={project} from={from} />
}
