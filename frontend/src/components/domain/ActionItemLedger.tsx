import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, History, Pencil, Plus } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Drawer } from "@/components/ui/Drawer";
import { Input } from "@/components/ui/Input";
import { LoadingState } from "@/components/ui/LoadingState";
import { Modal } from "@/components/ui/Modal";
import { Select } from "@/components/ui/Select";
import {
  addActionItem,
  getActionItemHistory,
  listPostmortemActionItems,
  updateActionItem,
} from "@/api/actionItems";
import { useAssignableMembers, type MemberOption } from "@/hooks/useAssignableMembers";
import {
  ACTION_ITEM_STATUS_LABELS,
  actionItemErrorMessage,
  buildPatch,
  eventLines,
  eventTitle,
  formFromItem,
  formatDueDate,
  isVersionConflict,
  ownerText,
  safeTicketUrl,
  ticketUrlError,
  type ActionItemForm,
} from "@/utils/actionItems";
import { formatDateTime } from "@/utils/date";
import type { ActionItemPatch, TrackedActionItem } from "@/types/actionItem";
import type { ActionItemStatus, Postmortem } from "@/types/postmortem";

const STATUS_TONE: Record<ActionItemStatus, BadgeTone> = {
  open: "neutral",
  in_progress: "accent",
  done: "success",
  cancelled: "neutral",
};

const FIELD_CLASS = "flex flex-col gap-1 text-xs font-medium text-ink-muted";

/**
 * The action items of an APPROVED postmortem: tracked commitments that stay
 * manageable after the postmortem itself is closed. What each person may do
 * comes from the server (`allowedStatuses`, `canEdit`, `canCreate`).
 *
 * `fallback` (the postmortem's own read-only list) is shown while the ledger is
 * switched off, or for a postmortem whose items have not been migrated yet.
 */
export function ActionItemLedger({ postmortem, fallback }: { postmortem: Postmortem; fallback: ReactNode }) {
  const queryClient = useQueryClient();
  const queryKey = ["action-items", postmortem.id];
  const listQuery = useQuery({ queryKey, queryFn: () => listPostmortemActionItems(postmortem.id) });

  const [editing, setEditing] = useState<TrackedActionItem | "new" | null>(null);
  const [cancelling, setCancelling] = useState<TrackedActionItem | null>(null);
  const [historyOf, setHistoryOf] = useState<TrackedActionItem | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);

  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey }),
      queryClient.invalidateQueries({ queryKey: ["incident", postmortem.incidentId, "postmortem"] }),
    ]);

  const statusMutation = useMutation({
    mutationFn: ({ item, status }: { item: TrackedActionItem; status: ActionItemStatus }) =>
      updateActionItem(item.id, { expectedVersion: item.version, status }),
    onMutate: () => setRowError(null),
    onError: (error) => setRowError(actionItemErrorMessage(error)),
    // Success or failure, show what the server now holds.
    onSettled: refresh,
  });

  if (listQuery.isLoading) return <LoadingState label="Loading action items…" />;
  if (listQuery.isError) {
    return (
      <div className="flex flex-col gap-2">
        {fallback}
        <div className="flex items-center gap-3">
          <p role="alert" className="text-xs text-critical">Failed to load action-item tracking.</p>
          <Button variant="secondary" size="sm" onClick={() => listQuery.refetch()}>
            Retry
          </Button>
        </div>
      </div>
    );
  }

  const data = listQuery.data;
  if (!data || !data.enabled) return <>{fallback}</>;

  const overdue = data.items.filter((item) => item.isOverdue).length;

  return (
    <div className="flex flex-col gap-2">
      <div className="flex min-h-8 items-center justify-between gap-3">
        <div aria-live="polite">
          {overdue > 0 && <Badge tone="critical">{overdue} overdue</Badge>}
        </div>
        {data.canCreate && (
          <Button variant="ghost" size="sm" onClick={() => setEditing("new")}>
            <Plus className="h-3 w-3" /> Add action item
          </Button>
        )}
      </div>

      {rowError && <p role="alert" className="text-xs text-critical">{rowError}</p>}

      {data.items.length === 0 ? (
        postmortem.actionItems.length > 0 ? (
          fallback
        ) : (
          <p className="text-sm text-ink-muted">No action items yet.</p>
        )
      ) : (
        <ul className="flex flex-col gap-2" aria-label="Tracked action items">
          {data.items.map((item) => (
            <ActionItemRow
              key={item.id}
              item={item}
              busy={statusMutation.isPending && statusMutation.variables?.item.id === item.id}
              onStatus={(status) =>
                status === "cancelled" ? setCancelling(item) : statusMutation.mutate({ item, status })
              }
              onEdit={() => setEditing(item)}
              onHistory={() => setHistoryOf(item)}
            />
          ))}
        </ul>
      )}

      {editing !== null && (
        <EditDialog
          postmortemId={postmortem.id}
          item={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onChanged={refresh}
        />
      )}
      {cancelling && <CancelDialog item={cancelling} onClose={() => setCancelling(null)} onChanged={refresh} />}
      {historyOf && <HistoryDrawer item={historyOf} onClose={() => setHistoryOf(null)} />}
    </div>
  );
}

function ActionItemRow({
  item,
  busy,
  onStatus,
  onEdit,
  onHistory,
}: {
  item: TrackedActionItem;
  busy: boolean;
  onStatus: (status: ActionItemStatus) => void;
  onEdit: () => void;
  onHistory: () => void;
}) {
  const ticket = safeTicketUrl(item.externalTicketUrl);
  return (
    <li className="flex flex-col gap-1.5 rounded-md border border-border bg-white/[0.04] px-3 py-2.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <p
          className={`min-w-0 flex-1 break-words text-sm ${item.status === "cancelled" ? "text-ink-muted line-through" : "text-ink"}`}
        >
          {item.description}
        </p>
        <div className="flex items-center gap-1.5">
          {item.isOverdue && <Badge tone="critical">Overdue</Badge>}
          {item.allowedStatuses.length > 0 ? (
            <Select
              aria-label={`Status of ${item.description}`}
              value={item.status}
              disabled={busy}
              onChange={(event) => onStatus(event.target.value as ActionItemStatus)}
              className="h-8 w-36 text-xs"
            >
              {[item.status, ...item.allowedStatuses].map((status) => (
                <option key={status} value={status}>
                  {ACTION_ITEM_STATUS_LABELS[status]}
                </option>
              ))}
            </Select>
          ) : (
            <Badge tone={STATUS_TONE[item.status]}>{ACTION_ITEM_STATUS_LABELS[item.status]}</Badge>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-muted">
        <span>
          Owner: <span className="font-medium text-ink">{ownerText(item)}</span>
        </span>
        <span>
          Due:{" "}
          <span className={`font-medium ${item.isOverdue ? "text-critical" : "text-ink"}`}>
            {item.dueDate ? formatDueDate(item.dueDate) : "No due date"}
          </span>
        </span>
        {ticket && (
          <a href={ticket} target="_blank" rel="noreferrer" className="flex items-center gap-1 text-accent hover:underline">
            Ticket <ExternalLink className="h-3 w-3" />
          </a>
        )}
        <span className="ml-auto flex items-center gap-1">
          {item.canEdit && (
            <Button variant="ghost" size="sm" onClick={onEdit} aria-label={`Edit ${item.description}`}>
              <Pencil className="h-3 w-3" /> Edit
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onHistory} aria-label={`History of ${item.description}`}>
            <History className="h-3 w-3" /> History
          </Button>
        </span>
      </div>

      {item.cancelledReason && (
        <p className="text-xs text-ink-muted">Cancelled: {item.cancelledReason}</p>
      )}
    </li>
  );
}

export function OwnerOptions({ members, current }: { members: MemberOption[]; current: { id: string; name: string } | null }) {
  return (
    <>
      <option value="">Unassigned</option>
      {current && !members.some((member) => member.id === current.id) && (
        <option value={current.id}>{current.name}</option>
      )}
      {members.map((member) => (
        <option key={member.id} value={member.id}>
          {member.name}
        </option>
      ))}
    </>
  );
}

/** Create (`item === null`) or edit. A version conflict reloads and keeps the dialog's message. */
function EditDialog({
  postmortemId,
  item,
  onClose,
  onChanged,
}: {
  postmortemId: string;
  item: TrackedActionItem | null;
  onClose: () => void;
  onChanged: () => Promise<unknown>;
}) {
  const { members, isError: membersFailed } = useAssignableMembers(true);
  const [form, setForm] = useState<ActionItemForm>(() => formFromItem(item));
  const set = (field: keyof ActionItemForm) => (value: string) => setForm((f) => ({ ...f, [field]: value }));

  const mutation = useMutation({
    mutationFn: () => {
      if (item) return updateActionItem(item.id, buildPatch(item, form) as ActionItemPatch);
      return addActionItem(postmortemId, {
        description: form.description.trim(),
        ownerUserId: form.ownerUserId || null,
        ownerLabel: form.ownerLabel.trim() || null,
        dueDate: form.dueDate || null,
        externalTicketUrl: form.externalTicketUrl.trim() || null,
      });
    },
    onSuccess: async () => {
      await onChanged();
      onClose();
    },
    onError: (error) => {
      if (isVersionConflict(error)) void onChanged();
    },
  });

  const urlError = ticketUrlError(form.externalTicketUrl);
  // After a conflict this dialog holds a stale version: saving again cannot work.
  const stale = mutation.isError && isVersionConflict(mutation.error);
  const canSave = form.description.trim().length > 0 && !urlError && !stale;

  return (
    <Modal open onClose={onClose} title={item ? "Edit action item" : "Add action item"}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (canSave) mutation.mutate();
        }}
      >
        <label className={FIELD_CLASS}>
          Description
          <textarea
            required
            rows={3}
            maxLength={2000}
            value={form.description}
            onChange={(event) => set("description")(event.target.value)}
            className="w-full rounded-md border border-border bg-white/[0.04] px-3 py-2 text-sm text-ink focus-visible:border-accent"
          />
        </label>
        <label className={FIELD_CLASS}>
          Owner
          <Select
            aria-label="Owner"
            value={form.ownerUserId}
            onChange={(event) => set("ownerUserId")(event.target.value)}
          >
            <OwnerOptions
              members={members}
              current={item?.owner.userId ? { id: item.owner.userId, name: ownerText(item) } : null}
            />
          </Select>
        </label>
        {membersFailed && <p role="alert" className="text-xs text-critical">Could not load the member list.</p>}
        <label className={FIELD_CLASS}>
          Team or other owner name (optional)
          <Input maxLength={200} value={form.ownerLabel} onChange={(event) => set("ownerLabel")(event.target.value)} />
        </label>
        <label className={FIELD_CLASS}>
          Due date
          <Input type="date" value={form.dueDate} onChange={(event) => set("dueDate")(event.target.value)} />
        </label>
        <label className={FIELD_CLASS}>
          Ticket link (https)
          <Input
            type="url"
            placeholder="https://…"
            value={form.externalTicketUrl}
            onChange={(event) => set("externalTicketUrl")(event.target.value)}
          />
        </label>
        {urlError && <p role="alert" className="text-xs text-critical">{urlError}</p>}
        {mutation.isError && (
          <p role="alert" className="text-xs text-critical">{actionItemErrorMessage(mutation.error)}</p>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Close
          </Button>
          <Button type="submit" variant="primary" size="sm" disabled={!canSave} isLoading={mutation.isPending}>
            Save
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function CancelDialog({
  item,
  onClose,
  onChanged,
}: {
  item: TrackedActionItem;
  onClose: () => void;
  onChanged: () => Promise<unknown>;
}) {
  const [reason, setReason] = useState("");
  const mutation = useMutation({
    mutationFn: () =>
      updateActionItem(item.id, {
        expectedVersion: item.version,
        status: "cancelled",
        cancelledReason: reason.trim(),
      }),
    onSuccess: async () => {
      await onChanged();
      onClose();
    },
    onError: (error) => {
      if (isVersionConflict(error)) void onChanged();
    },
  });
  const stale = mutation.isError && isVersionConflict(mutation.error);

  return (
    <Modal open onClose={onClose} title="Cancel action item" description={item.description}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (reason.trim() && !stale) mutation.mutate();
        }}
      >
        <label className={FIELD_CLASS}>
          Reason (required, kept in the item's history)
          <textarea
            required
            rows={3}
            maxLength={1000}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            className="w-full rounded-md border border-border bg-white/[0.04] px-3 py-2 text-sm text-ink focus-visible:border-accent"
          />
        </label>
        {mutation.isError && (
          <p role="alert" className="text-xs text-critical">{actionItemErrorMessage(mutation.error)}</p>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Keep item
          </Button>
          <Button
            type="submit"
            variant="danger"
            size="sm"
            disabled={!reason.trim() || stale}
            isLoading={mutation.isPending}
          >
            Cancel item
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function HistoryDrawer({ item, onClose }: { item: TrackedActionItem; onClose: () => void }) {
  const historyQuery = useQuery({
    queryKey: ["action-item-history", item.id, item.version],
    queryFn: () => getActionItemHistory(item.id),
  });
  return (
    <Drawer open onClose={onClose} title="Action item history">
      <p className="mb-3 break-words text-sm text-ink">{item.description}</p>
      {historyQuery.isLoading && <LoadingState label="Loading history…" />}
      {historyQuery.isError && (
        <p role="alert" className="text-xs text-critical">{actionItemErrorMessage(historyQuery.error)}</p>
      )}
      {historyQuery.data?.length === 0 && <p className="text-sm text-ink-muted">No history yet.</p>}
      <ol className="flex flex-col gap-3">
        {historyQuery.data?.map((event) => (
          <li key={event.id} className="rounded-md border border-border bg-white/[0.04] px-3 py-2">
            <p className="text-xs font-medium text-ink">{eventTitle(event)}</p>
            <p className="text-[11px] text-ink-subtle">
              {event.actorName ?? event.actor} · {formatDateTime(event.occurredAt)}
            </p>
            <ul className="mt-1 flex flex-col gap-0.5">
              {eventLines(event).map((line) => (
                <li key={line} className="break-words text-xs text-ink-muted">{line}</li>
              ))}
            </ul>
          </li>
        ))}
      </ol>
    </Drawer>
  );
}
