import { useEffect, useEffectEvent, useState, type ReactNode } from "react";
import type { SiteApi } from "../../api";

export type RecordEntry = {
  revision: number;
  request_id: string;
  actor_id: string;
  recorded_at_ms: number;
};
export type Notice = { text: string; tone?: "success" | "error" };

export function Message({ id, notice }: { id: string; notice: Notice | null }) {
  return <p id={id} role="status" className={"message " + (notice?.tone ?? "")}>{notice?.text}</p>;
}

type HistoryProps<T> = {
  api: SiteApi;
  assignments?: boolean;
  path?: string;
  disabledMessage?: string;
  valid: (entry: T) => boolean;
  onLatest: (entry: T) => void;
  children: (entry: T) => ReactNode;
};
type Page<T> = { items: T[]; next_before_revision: number | null };

// A failed read retries the same cursor. A successful write remounts only this history.
export function History<T extends RecordEntry>({ api, assignments, path, disabledMessage, valid, onLatest, children }: HistoryProps<T>) {
  const [rows, setRows] = useState<T[]>([]);
  const [request, setRequest] = useState<{ before: number | null }>({ before: null });
  const [next, setNext] = useState<number | null>(null);
  const [loading, setLoading] = useState(Boolean(path));
  const [failed, setFailed] = useState(false);
  const applyLatest = useEffectEvent(onLatest);

  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    const { signal } = controller;
    const { before } = request;
    const url = path + (path.includes("?") ? "&" : "?") + "limit=10" + (before ? "&before_revision=" + before : "");
    setLoading(true);
    setFailed(false);
    api.get<Page<T>>(url, signal).then(({ items, next_before_revision }) => {
      if (signal.aborted) return;
      if (!Array.isArray(items) || items.length > 10 || !items.every((entry, index) =>
        Number.isSafeInteger(entry.revision) && entry.revision > 0
        && entry.revision < (index ? items[index - 1].revision : before ?? Infinity)
        && typeof entry.request_id === "string" && typeof entry.actor_id === "string"
        && Number.isFinite(entry.recorded_at_ms) && valid(entry))
        || (next_before_revision !== null && next_before_revision !== items.at(-1)?.revision)) {
        throw new Error("记录格式无效");
      }
      setRows(previous => before ? previous.concat(items) : items);
      setNext(next_before_revision);
      if (!before && items[0]) applyLatest(items[0]);
    }).catch(() => {
      if (!signal.aborted) setFailed(true);
    }).finally(() => {
      if (!signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [api, path, request, valid]);

  const label = assignments ? "分派记录" : "处理记录";
  const text = !path ? disabledMessage ?? "" : loading ? "正在读取" + label + "…" : failed ? label + "读取失败。" : rows.length ? "" : "暂无" + label + "。";
  return <>
    <ol id={assignments ? "duty-list" : "audit-list"}>
      {rows.map(entry => <li key={entry.revision}>{children(entry)}</li>)}
    </ol>
    <Message id={assignments ? "duty-history-message" : "audit-message"} notice={{ text, tone: failed ? "error" : undefined }}/>
    <button className="secondary" id={assignments ? "duty-more" : "more-audit"} hidden={loading || (!failed && !next)}
      onClick={() => setRequest({ before: failed ? request.before : next })}>
      {failed ? "重试读取" : "查看更早记录"}
    </button>
  </>;
}
