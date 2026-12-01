import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileText, Plus, Trash2 } from "lucide-react";
import { Card, CardContent } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { LoadingState } from "@/components/ui/LoadingState";
import { ActionItemLedger, OwnerOptions } from "@/components/domain/ActionItemLedger";
import { useAssignableMembers } from "@/hooks/useAssignableMembers";
import {
  ACTION_ITEM_STATUS_LABELS,
  DRAFT_STATUSES,
  actionItemErrorMessage,
  formatDueDate,
  safeTicketUrl,
  ticketUrlError,
} from "@/utils/actionItems";
import {
  approvePostmortem,
  generatePostmortem,
  getPostmortemByIncident,
  updatePostmortem,
} from "@/api/postmortems";
import type { ActionItem, ActionItemStatus, Postmortem } from "@/types/postmortem";
import type { Incident } from "@/types/incident";
import type { ApiError } from "@/types/common";
import { useAuth } from "@/context/AuthContext";
import { formatRelativeTime } from "@/utils/date";

const STATUS_TONE: Record<Postmortem["status"], "neutral" | "warning" | "accent" | "success"> = {
  draft: "neutral",
  in_review: "warning",
  approved: "success",
  published: "success",
};

/**
 * A postmortem is incident-scoped -- there is no standalone `GET
 * /postmortems` list endpoint on the real backend, only per-incident
 * lookup/create/update/approve (confirmed by direct inspection). This is
 * why the workflow lives as a tab on the incident detail page, not a
 * separate top-level `/postmortems` route.
 */
export function PostmortemPanel({ incident }: { incident: Incident }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<{ rootCause: string; actionItems: ActionItem[] } | null>(null);

  const canWrite = Boolean(user?.permissions.includes("postmortem:write"));
  const canApprove = Boolean(user?.permissions.includes("postmortem:approve"));

  const postmortemQuery = useQuery({
    queryKey: ["incident", incident.id, "postmortem"],
    queryFn: () => getPostmortemByIncident(incident.id),
  });

  const postmortem = postmortemQuery.data ?? null;
  const editable = postmortem !== null && (postmortem.status === "draft" || postmortem.status === "in_review") && canWrite;

  useEffect(() => {
    if (postmortem) {
      setDraft({ rootCause: postmortem.rootCause ?? "", actionItems: postmortem.actionItems });
    } else {
      setDraft(null);
    }
  }, [postmortem]);

  const { members } = useAssignableMembers(editable);
  const setItem = (index: number, change: Partial<ActionItem>) =>
    setDraft((d) =>
      d ? { ...d, actionItems: d.actionItems.map((it, i) => (i === index ? { ...it, ...change } : it)) } : d,
    );
  const draftUrlError = draft?.actionItems
    .map((item) => ticketUrlError(item.externalTicketUrl ?? ""))
    .find(Boolean);

  const generateMutation = useMutation({
    mutationFn: () => generatePostmortem(incident.id),
    onSuccess: (result) => {
      queryClient.setQueryData(["incident", incident.id, "postmortem"], result);
    },
  });

  const saveMutation = useMutation({
    mutationFn: (patch: { rootCause?: string; actionItems?: ActionItem[]; status?: "draft" | "in_review" }) =>
      updatePostmortem(postmortem!.id, patch),
    onSuccess: (result) => {
      queryClient.setQueryData(["incident", incident.id, "postmortem"], result);
    },
  });

  const approveMutation = useMutation({
    mutationFn: () => approvePostmortem(postmortem!.id),
    onSuccess: (result) => {
      queryClient.setQueryData(["incident", incident.id, "postmortem"], result);
      // Approval turns the items into tracked commitments.
      void queryClient.invalidateQueries({ queryKey: ["action-items", result.id] });
    },
  });

  if (postmortemQuery.isLoading) return <LoadingState label="Loading postmortem…" />;

  if (postmortemQuery.isError) {
    const apiError = postmortemQuery.error as unknown as ApiError;
    if (apiError?.status === 403) {
      return (
        <Card>
          <CardContent className="py-8 text-center text-sm text-ink-muted">
            A postmortem exists for this incident, but your role on this project doesn't allow you to view it. A draft
            needs <span className="font-medium text-ink">postmortem:write</span> or{" "}
            <span className="font-medium text-ink">postmortem:approve</span>; an approved one also allows{" "}
            <span className="font-medium text-ink">incident:read</span>.
          </CardContent>
        </Card>
      );
    }
    return (
      <Card>
        <CardContent className="flex flex-col items-center gap-3 py-8 text-center">
          <p role="alert" className="text-sm text-critical">Failed to load the postmortem.</p>
          <Button variant="secondary" onClick={() => postmortemQuery.refetch()}>
            Retry
          </Button>
        </CardContent>
      </Card>
    );
  }

  // No postmortem exists yet -- offer to generate one, subject to the same
  // real backend precondition `trigger_postmortem_generation` enforces
  // (incident must be resolved/closed) plus `postmortem:write`.
  if (!postmortem) {
    const incidentReady = incident.status === "resolved" || incident.status === "closed";
    return (
      <Card>
        <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
          <FileText className="h-6 w-6 text-accent" />
          {!incidentReady && (
            <p className="text-sm text-ink-muted">
              This incident must be resolved or closed before a postmortem can be generated.
            </p>
          )}
          {incidentReady && !canWrite && (
            <p className="text-sm text-ink-muted">You need the postmortem:write permission to generate one.</p>
          )}
          {incidentReady && canWrite && (
            <p className="text-sm text-ink-muted">No postmortem exists for this incident yet.</p>
          )}
          <Button
            variant="primary"
            disabled={!incidentReady || !canWrite || generateMutation.isPending}
            isLoading={generateMutation.isPending}
            onClick={() => generateMutation.mutate()}
          >
            Generate postmortem
          </Button>
          {generateMutation.isError && (
            <p role="alert" className="text-xs text-critical">Failed to generate a postmortem. Please try again.</p>
          )}
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <Card>
        <CardContent className="flex flex-col gap-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Badge tone={STATUS_TONE[postmortem.status]}>{postmortem.status.replace("_", " ")}</Badge>
              <span className="text-xs text-ink-subtle">Updated {formatRelativeTime(postmortem.updatedAt)}</span>
            </div>
            <div className="flex gap-2">
              {editable && postmortem.status === "draft" && (
                <Button
                  variant="secondary"
                  size="sm"
                  isLoading={saveMutation.isPending}
                  onClick={() => saveMutation.mutate({ status: "in_review" })}
                >
                  Submit for review
                </Button>
              )}
              {canApprove && (postmortem.status === "draft" || postmortem.status === "in_review") && (
                <Button variant="primary" size="sm" isLoading={approveMutation.isPending} onClick={() => approveMutation.mutate()}>
                  Approve
                </Button>
              )}
            </div>
          </div>

          <div>
            <label
              htmlFor="postmortem-root-cause"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-ink-subtle"
            >
              Root cause {editable && <span className="normal-case text-ink-subtle">(editable while draft/in review)</span>}
            </label>
            {editable ? (
              <textarea
                id="postmortem-root-cause"
                value={draft?.rootCause ?? ""}
                onChange={(e) => setDraft((d) => (d ? { ...d, rootCause: e.target.value } : d))}
                rows={4}
                className="w-full rounded-md border border-border bg-white/[0.04] px-3 py-2 text-sm text-ink focus-visible:border-accent"
              />
            ) : (
              <p className="text-sm text-ink">{postmortem.rootCause ?? "Not yet determined."}</p>
            )}
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <p className="text-xs font-medium uppercase tracking-wide text-ink-subtle">Action items</p>
              {editable && (
                <button
                  type="button"
                  className="flex items-center gap-1 text-xs font-medium text-accent hover:underline"
                  onClick={() =>
                    setDraft((d) =>
                      d ? { ...d, actionItems: [...d.actionItems, { description: "", owner: null, status: "open" }] } : d,
                    )
                  }
                >
                  <Plus className="h-3 w-3" /> Add item
                </button>
              )}
            </div>
            {editable ? (
              <>
                {draft?.actionItems.length === 0 && <p className="text-sm text-ink-muted">No action items yet.</p>}
                <ul className="flex flex-col gap-2">
                  {(draft?.actionItems ?? []).map((item, index) => (
                    <li
                      key={item.id ?? `new-${index}`}
                      className="flex flex-col gap-2 rounded-md border border-border bg-white/[0.04] px-2.5 py-2"
                    >
                      <div className="flex items-center gap-2">
                        <input
                          value={item.description}
                          onChange={(e) => setItem(index, { description: e.target.value })}
                          placeholder="Action item description…"
                          aria-label="Action item description"
                          className="h-8 min-w-0 flex-1 rounded border border-border px-2 text-sm text-ink"
                        />
                        <select
                          value={item.status}
                          onChange={(e) => setItem(index, { status: e.target.value as ActionItemStatus })}
                          aria-label="Action item status"
                          className="h-8 rounded border border-border px-1.5 text-xs text-ink"
                        >
                          {DRAFT_STATUSES.map((s) => (
                            <option key={s} value={s}>
                              {ACTION_ITEM_STATUS_LABELS[s]}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          onClick={() =>
                            setDraft((d) =>
                              d ? { ...d, actionItems: d.actionItems.filter((_, i) => i !== index) } : d,
                            )
                          }
                          aria-label="Remove action item"
                          className="text-ink-subtle hover:text-critical"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      <div className="grid gap-2 sm:grid-cols-3">
                        <select
                          value={item.ownerUserId ?? ""}
                          onChange={(e) => setItem(index, { ownerUserId: e.target.value || null })}
                          aria-label="Action item owner"
                          className="h-8 min-w-0 rounded border border-border px-1.5 text-xs text-ink"
                        >
                          <OwnerOptions
                            members={members}
                            current={item.ownerUserId ? { id: item.ownerUserId, name: "Current owner" } : null}
                          />
                        </select>
                        <input
                          type="date"
                          value={item.dueDate ?? ""}
                          onChange={(e) => setItem(index, { dueDate: e.target.value || null })}
                          aria-label="Action item due date"
                          className="h-8 min-w-0 rounded border border-border px-2 text-xs text-ink"
                        />
                        <input
                          type="url"
                          value={item.externalTicketUrl ?? ""}
                          onChange={(e) => setItem(index, { externalTicketUrl: e.target.value || null })}
                          placeholder="https://… ticket link"
                          aria-label="Action item ticket link"
                          className="h-8 min-w-0 rounded border border-border px-2 text-xs text-ink"
                        />
                      </div>
                      {item.owner && <p className="text-[11px] text-ink-subtle">Owner note: {item.owner}</p>}
                    </li>
                  ))}
                </ul>
                {draftUrlError && <p role="alert" className="mt-1 text-xs text-critical">{draftUrlError}</p>}
              </>
            ) : postmortem.status === "approved" || postmortem.status === "published" ? (
              <ActionItemLedger
                postmortem={postmortem}
                fallback={<ReadOnlyActionItems items={postmortem.actionItems} />}
              />
            ) : (
              <ReadOnlyActionItems items={postmortem.actionItems} />
            )}
          </div>

          {editable && (
            <div className="flex justify-end gap-2 border-t border-border pt-3">
              <Button
                variant="primary"
                size="sm"
                isLoading={saveMutation.isPending}
                disabled={Boolean(draftUrlError)}
                onClick={() =>
                  draft && saveMutation.mutate({ rootCause: draft.rootCause, actionItems: draft.actionItems })
                }
              >
                Save changes
              </Button>
            </div>
          )}
          {saveMutation.isError && (
            <p role="alert" className="text-xs text-critical">
              Failed to save. {actionItemErrorMessage(saveMutation.error)}
            </p>
          )}
          {approveMutation.isError && <p role="alert" className="text-xs text-critical">Failed to approve. Please try again.</p>}
        </CardContent>
      </Card>
    </div>
  );
}

function ReadOnlyActionItems({ items }: { items: ActionItem[] }) {
  if (items.length === 0) return <p className="text-sm text-ink-muted">No action items yet.</p>;
  return (
    <ul className="flex flex-col gap-2">
      {items.map((item, index) => {
        const ticket = safeTicketUrl(item.externalTicketUrl);
        return (
          <li
            key={item.id ?? index}
            className="flex flex-col gap-1 rounded-md border border-border bg-white/[0.04] px-2.5 py-2"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="min-w-0 break-words text-sm text-ink">{item.description}</span>
              <Badge tone="neutral">{ACTION_ITEM_STATUS_LABELS[item.status]}</Badge>
            </div>
            {(item.owner || item.dueDate || ticket) && (
              <p className="flex flex-wrap gap-x-4 text-xs text-ink-muted">
                {item.owner && <span>Owner: {item.owner}</span>}
                {item.dueDate && <span>Due: {formatDueDate(item.dueDate)}</span>}
                {ticket && (
                  <a href={ticket} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                    Ticket
                  </a>
                )}
              </p>
            )}
          </li>
        );
      })}
    </ul>
  );
}
