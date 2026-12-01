// Pure presentation and form logic for action items (unit-tested in
// e2e/action-item-helpers.unit.spec.ts). Relative imports keep it loadable there.
import type { ActionItemStatus } from "../types/postmortem";
import type { ActionItemEvent, ActionItemPatch, TrackedActionItem } from "../types/actionItem";
import type { ApiError } from "../types/common";

// "done" is the stored value; people see "Completed".
export const ACTION_ITEM_STATUS_LABELS: Record<ActionItemStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  done: "Completed",
  cancelled: "Cancelled",
};

/** Statuses a draft postmortem may set. Cancelling is a ledger action on approved items. */
export const DRAFT_STATUSES: ActionItemStatus[] = ["open", "in_progress", "done"];

/** `YYYY-MM-DD` shown as that calendar day in every time zone. */
export function formatDueDate(value: string): string {
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
}

export function ownerText(item: TrackedActionItem): string {
  const { displayName, label, userId, active } = item.owner;
  const name = userId ? (displayName ?? "Former member") : label;
  if (!name) return "Unassigned";
  return userId && !active ? `${name} (inactive)` : name;
}

/** Only `https:` links are ever rendered as links. */
export function safeTicketUrl(value: string | null | undefined): string | null {
  return value && /^https:\/\//i.test(value) ? value : null;
}

export function ticketUrlError(value: string): string | null {
  return value.trim() && !safeTicketUrl(value.trim()) ? "The ticket link must start with https://." : null;
}

export interface ActionItemForm {
  description: string;
  ownerUserId: string;
  ownerLabel: string;
  dueDate: string;
  externalTicketUrl: string;
}

export function formFromItem(item: TrackedActionItem | null): ActionItemForm {
  return {
    description: item?.description ?? "",
    ownerUserId: item?.owner.userId ?? "",
    ownerLabel: item?.owner.label ?? "",
    dueDate: item?.dueDate ?? "",
    externalTicketUrl: item?.externalTicketUrl ?? "",
  };
}

const orNull = (value: string): string | null => value.trim() || null;

/** The changed fields only, so saving never overwrites what the user did not touch. */
export function buildPatch(item: TrackedActionItem, form: ActionItemForm): ActionItemPatch {
  const before = formFromItem(item);
  const patch: ActionItemPatch = { expectedVersion: item.version };
  if (form.description.trim() !== before.description) patch.description = form.description.trim();
  if (form.ownerUserId !== before.ownerUserId) patch.ownerUserId = orNull(form.ownerUserId);
  if (form.ownerLabel.trim() !== before.ownerLabel) patch.ownerLabel = orNull(form.ownerLabel);
  if (form.dueDate !== before.dueDate) patch.dueDate = orNull(form.dueDate);
  if (form.externalTicketUrl.trim() !== before.externalTicketUrl) {
    patch.externalTicketUrl = orNull(form.externalTicketUrl);
  }
  return patch;
}

export function isVersionConflict(error: unknown): boolean {
  return (error as ApiError | null)?.errorCode === "action_item.version_conflict";
}

export function actionItemErrorMessage(error: unknown): string {
  const api = error as ApiError | null;
  if (isVersionConflict(error)) {
    return "Someone else changed this item. The latest version is shown; please apply your change again.";
  }
  if (api?.status === 403) return "You don't have permission to make that change.";
  if (api?.status === 422) return "Some values are not valid. Check the fields and try again.";
  if (api?.status && api.status < 500 && api.message) return api.message;
  return "Something went wrong. Please try again.";
}

const FIELD_LABELS: Record<string, string> = {
  description: "description",
  status: "status",
  ownerUserId: "owner",
  ownerLabel: "owner name",
  dueDate: "due date",
  externalTicketUrl: "ticket link",
  cancelledReason: "cancellation reason",
  reminder: "reminder",
};

const EVENT_LABELS: Record<string, string> = {
  created: "Created",
  updated: "Edited",
  status_changed: "Status changed",
  cancelled: "Cancelled",
  reopened: "Reopened",
  reminder_sent: "Reminder sent",
};

export function eventTitle(event: ActionItemEvent): string {
  return EVENT_LABELS[event.eventType] ?? event.eventType.replace(/_/g, " ");
}

/** One readable line per changed field. Owner ids are not meaningful to people. */
export function eventLines(event: ActionItemEvent): string[] {
  if (event.eventType === "reminder_sent") {
    return [event.changes.reminder?.to === "overdue" ? "Overdue reminder" : "Due-soon reminder"];
  }
  return Object.entries(event.changes).map(([field, change]) => {
    const label = FIELD_LABELS[field] ?? field;
    if (field === "ownerUserId") return change.to ? "owner assigned" : "owner removed";
    const show = (value: unknown): string => {
      if (value === null || value === undefined || value === "") return "none";
      if (field === "status") return ACTION_ITEM_STATUS_LABELS[value as ActionItemStatus] ?? String(value);
      if (field === "dueDate") return formatDueDate(String(value));
      return String(value);
    };
    return event.eventType === "created"
      ? `${label}: ${show(change.to)}`
      : `${label}: ${show(change.from)} → ${show(change.to)}`;
  });
}
