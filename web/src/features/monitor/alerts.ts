import type { Actor } from "../../api";

export const statusLabels = new Map([
  ["open", "待确认"], ["acknowledged", "已确认"], ["resolved", "已处理"],
]);

export function requestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
}

export const events = new Map<string, [name: string, tone: string]>([
  ["disk_low", ["磁盘空间不足", "danger"]],
  ["disk_recovered", ["磁盘空间恢复", "ok"]],
  ["degraded", ["采集降级", "warning"]],
  ["agent_connected", ["连接成功", "ok"]],
  ["agent_reconnected", ["重新连接", "ok"]],
  ["agent_disconnected", ["连接断开", "warning"]],
  ["agent_startup_failed", ["启动失败", "danger"]],
  ["agent_socket_permission_denied", ["套接字访问被拒绝", "danger"]],
  ["agent_socket_permissions_invalid", ["套接字权限异常", "danger"]],
  ["agent_socket_not_socket", ["套接字类型异常", "danger"]],
]);

export type Grants = Pick<Actor["permissions"], "alert_handle" | "audit_read">;
export type Revision = { status: string; revision: number };
export type Cursor = { agent_id: string; code: string; occurred_at_ms: number | bigint };
export type Alert = Cursor & Revision & { site_id: string };
export type AlertPage = {
  actor_id: string;
  permissions: Grants;
  items: Alert[];
  next_cursor: Cursor | null;
};
export type Filters = { limit: string; agent_id?: string; code?: string; from_ms?: string; to_ms?: string; status?: string };

const clock = new Intl.DateTimeFormat("sv-SE", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
});

export function timestamp(ms: number | bigint | null | undefined) {
  if (ms == null) return "—";
  if (ms > 8640000000000000) return `${ms} ms`;
  return clock.format(Number(ms)).replace(",", ".");
}

// A 64-bit alert time is part of the record identity, even when outside Date's range.
export function parseAlerts(raw: string): AlertPage {
  return JSON.parse(raw, (key: string, value: unknown, context?: { source?: string }) => {
    if (key === "occurred_at_ms" && typeof value === "number" && !Number.isSafeInteger(value)) {
      if (!context?.source) throw new Error("浏览器无法精确读取告警时间");
      return BigInt(context.source);
    }
    return value;
  });
}

export function wireTimestamp(value: number | bigint) {
  if (typeof value === "number") return value;
  const { rawJSON } = JSON as JSON & { rawJSON?: (source: string) => unknown };
  if (!rawJSON) throw new Error("此浏览器无法精确提交该时间，请升级浏览器。");
  return rawJSON(String(value));
}

function validCursor(item: Cursor) {
  return item && typeof item.agent_id === "string" && typeof item.code === "string"
    && (Number.isSafeInteger(item.occurred_at_ms) || typeof item.occurred_at_ms === "bigint")
    && item.occurred_at_ms >= 0 && item.occurred_at_ms <= 9223372036854775807n;
}

export function validPage(page: AlertPage, actor: Actor) {
  return page?.actor_id === actor.actor_id && page.permissions?.alert_handle === actor.permissions.alert_handle
    && page.permissions.audit_read === actor.permissions.audit_read && Array.isArray(page.items)
    && page.items.every(item => validCursor(item) && item.site_id === actor.site_id
      && statusLabels.has(item.status) && Number.isSafeInteger(item.revision) && item.revision >= 0)
    && (page.next_cursor === null || validCursor(page.next_cursor));
}

function localMinute(value: string) {
  const date = new Date(value);
  // Reject nonexistent local times during spring-forward transitions.
  if (!(date.getTime() >= 0) || date.getHours() !== Number(value.slice(-5, -3))
      || date.getMinutes() !== Number(value.slice(-2))) {
    throw new Error("请选择有效的本地时间，不能早于 Unix 纪元。");
  }
  return date.getTime();
}

export function readFilters(form: HTMLFormElement): Filters {
  const data = new FormData(form);
  const value = (key: string) => String(data.get(key) ?? "").trim();
  const filters: Filters = { limit: value("limit") };
  for (const key of ["agent_id", "code", "status"] as const) {
    if (value(key)) filters[key] = value(key);
  }
  if (value("from")) filters.from_ms = String(localMinute(value("from")));
  if (value("to")) filters.to_ms = String(localMinute(value("to")) + 59999);
  if (Number(filters.from_ms) > Number(filters.to_ms)) throw new Error("开始时间不能晚于结束时间。");
  return filters;
}

export function alertsPath(filters: Filters, cursor?: Cursor) {
  const params = new URLSearchParams({ include_handling: "true", ...filters });
  if (cursor) {
    params.set("before_ms", String(cursor.occurred_at_ms));
    params.set("before_agent_id", cursor.agent_id);
    params.set("before_code", cursor.code);
  }
  return "/linux-agent/alerts?" + params;
}
