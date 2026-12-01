import type { ISODateString, UUID } from "./common";
import type { ActionItemStatus } from "./postmortem";

// Matches `app.core.action_items.schemas` field-for-field (camelCased at the
// API boundary).
export interface ActionItemOwner {
  userId: UUID | null;
  displayName: string | null;
  /** Free text: a legacy owner string or a team name. */
  label: string | null;
  /** False when the assigned person is no longer an active member. */
  active: boolean;
}

export interface TrackedActionItem {
  id: UUID;
  organizationId: UUID;
  projectId: UUID;
  incidentId: UUID;
  postmortemId: UUID;
  description: string;
  status: ActionItemStatus;
  owner: ActionItemOwner;
  /** `YYYY-MM-DD`, no time zone. */
  dueDate: string | null;
  isOverdue: boolean;
  externalTicketUrl: string | null;
  completedAt: ISODateString | null;
  cancelledReason: string | null;
  tracked: boolean;
  version: number;
  createdAt: ISODateString;
  updatedAt: ISODateString;
  /** Server-computed: the statuses THIS user may move the item to. */
  allowedStatuses: ActionItemStatus[];
  canEdit: boolean;
}

export interface ActionItemList {
  /** False while the ledger is switched off on the server. */
  enabled: boolean;
  items: TrackedActionItem[];
  canCreate: boolean;
}

/** Only the fields present are changed; `null` clears a nullable one. */
export interface ActionItemPatch {
  expectedVersion: number;
  description?: string;
  status?: ActionItemStatus;
  ownerUserId?: UUID | null;
  ownerLabel?: string | null;
  dueDate?: string | null;
  externalTicketUrl?: string | null;
  cancelledReason?: string;
}

export interface ActionItemCreatePayload {
  description: string;
  ownerUserId?: UUID | null;
  ownerLabel?: string | null;
  dueDate?: string | null;
  externalTicketUrl?: string | null;
}

export interface ActionItemEvent {
  id: UUID;
  eventType: string;
  actor: string;
  actorName: string | null;
  /** Keys are camelCased field names. */
  changes: Record<string, { from: unknown; to: unknown }>;
  occurredAt: ISODateString;
}
