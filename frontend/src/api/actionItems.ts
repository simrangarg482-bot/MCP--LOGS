import { apiRequest, mockDelay } from "./client";
import { USE_MOCK_DATA } from "./config";
import type {
  ActionItemCreatePayload,
  ActionItemEvent,
  ActionItemList,
  ActionItemPatch,
  TrackedActionItem,
} from "@/types/actionItem";

// The mock data layer has no ledger: it reports "switched off", so the
// postmortem panel shows its own action-item list, exactly as against a server
// with `ACTION_LEDGER_ENABLED=false`.
function mockUnavailable(): never {
  throw { status: 409, message: "The action-item ledger is not enabled.", errorCode: "action_ledger.disabled" };
}

/** `GET /action-items?postmortem_id=` -- an approved postmortem's tracked items. */
export async function listPostmortemActionItems(postmortemId: string): Promise<ActionItemList> {
  if (USE_MOCK_DATA) {
    return mockDelay({ enabled: false, items: [], canCreate: false }, 200);
  }
  const params = new URLSearchParams({ postmortem_id: postmortemId, limit: "100" });
  return apiRequest<ActionItemList>(`/action-items?${params.toString()}`);
}

/** `PATCH /action-items/{id}` -- 409 `action_item.version_conflict` if it changed meanwhile. */
export async function updateActionItem(itemId: string, patch: ActionItemPatch): Promise<TrackedActionItem> {
  if (USE_MOCK_DATA) mockUnavailable();
  return apiRequest<TrackedActionItem>(`/action-items/${itemId}`, { method: "PATCH", body: patch });
}

/** `POST /postmortems/{id}/action-items` -- add a follow-up after approval. */
export async function addActionItem(
  postmortemId: string,
  payload: ActionItemCreatePayload,
): Promise<TrackedActionItem> {
  if (USE_MOCK_DATA) mockUnavailable();
  return apiRequest<TrackedActionItem>(`/postmortems/${postmortemId}/action-items`, {
    method: "POST",
    body: payload,
  });
}

/** `GET /action-items/{id}/history`, newest first. */
export async function getActionItemHistory(itemId: string): Promise<ActionItemEvent[]> {
  if (USE_MOCK_DATA) {
    return mockDelay([], 200);
  }
  return apiRequest<ActionItemEvent[]>(`/action-items/${itemId}/history`);
}
