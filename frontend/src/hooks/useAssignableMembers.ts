import { useQuery } from "@tanstack/react-query";
import { listOrgUsers } from "@/api/tenancy";
import { useTenant } from "@/context/TenantContext";

export interface MemberOption {
  id: string;
  name: string;
}

/**
 * Active members of the current organization, for an owner picker. The server
 * still decides who is assignable (the person must be able to view the
 * project's incidents) and rejects anyone else.
 */
export function useAssignableMembers(enabled: boolean): { members: MemberOption[]; isError: boolean } {
  const { organization } = useTenant();
  const query = useQuery({
    queryKey: ["users", organization?.id],
    queryFn: () => listOrgUsers(organization!.id),
    enabled: enabled && Boolean(organization),
  });
  const members = (query.data ?? [])
    .filter((user) => user.status === "active" && user.membershipStatus !== "deactivated")
    .map((user) => ({ id: user.id, name: user.name }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return { members, isError: query.isError };
}
