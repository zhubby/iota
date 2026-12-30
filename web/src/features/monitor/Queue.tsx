import { useEffect, useState } from "react";
import type { SiteApi } from "../../api";
import { timestamp } from "./alerts";

type Snapshot = {
  boot_id: number;
  seq: number;
  pending_count: number;
  capacity: number;
  sampling_paused: boolean;
  ack_timeout_ms: number;
  oldest_pending_at_ms: number | null;
  last_alert_at_ms: number | null;
  reported_at_ms: number;
  received_at_ms: number;
};
type Observation = {
  site_id: string;
  agent_id: string | null;
  enabled: boolean;
  connected: boolean;
  stale: boolean;
  queue: Snapshot | null;
};

function validQueue(data: Observation, site: string) {
  const { enabled, agent_id, connected, stale, queue } = data;
  if (data.site_id !== site || ![enabled, connected, stale].every(v => typeof v === "boolean")) return false;
  if (!enabled) return !connected && !stale && queue === null && agent_id === null;
  if (!agent_id || typeof agent_id !== "string") return false;
  if (queue === null) return !stale;
  return (connected || stale) && Number.isInteger(queue.pending_count) && queue.pending_count >= 0
    && Number.isInteger(queue.capacity) && queue.capacity > 0 && queue.pending_count <= queue.capacity
    && queue.sampling_paused === (queue.pending_count === queue.capacity)
    && [queue.boot_id, queue.seq, queue.ack_timeout_ms, queue.reported_at_ms, queue.received_at_ms].every(Number.isSafeInteger)
    && [queue.oldest_pending_at_ms, queue.last_alert_at_ms].every(v => v === null || Number.isSafeInteger(v));
}

function details(data: Observation | null, failed: boolean, loading: boolean) {
  if (failed) return { connection: "状态未知", text: "无法读取队列，将自动重试。也可以手动刷新队列。", tone: "error" };
  if (!data) return { connection: loading ? "读取中…" : "等待读取" };
  if (!data.enabled) return { connection: "未启用", text: "本站未启用 Linux Agent，仍可查询已入库的告警。" };
  const connection = data.connected ? "在线" : "离线";
  if (!data.queue) return { connection, state: "等待快照", text: "站点尚未收到队列快照，待回执数量未知。" };
  if (data.stale) return { connection, state: "快照已过期", text: "以上为上次快照，当前积压量和采样状态未知。", tone: "warning" };
  if (data.queue.sampling_paused) return { connection, state: "队列已满", text: "采样已暂停，收到站点入库回执并出队后恢复。", tone: "error" };
  return { connection, state: data.queue.pending_count ? "等待回执" : "队列已清空" };
}

export function Queue({ site, api }: { site?: string; api: SiteApi }) {
  const [data, setData] = useState<Observation | null>(null);
  const [failed, setFailed] = useState(false);
  const [loading, setLoading] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    if (!site) {
      setData(null);
      setFailed(false);
      setLoading(false);
      return;
    }
    let timer: number | undefined;
    let controller: AbortController | undefined;
    function stop() {
      window.clearTimeout(timer);
      controller?.abort();
    }
    async function poll() {
      stop();
      if (document.hidden || !site) {
        setData(null);
        setLoading(false);
        setFailed(false);
        return;
      }
      controller = new AbortController();
      const { signal } = controller;
      setLoading(true);
      setFailed(false);
      try {
        const next = await api.get<Observation>("/linux-agent/queue", signal);
        if (!validQueue(next, site)) throw new Error("队列数据无效");
        if (!signal.aborted) setData(next);
      } catch {
        if (signal.aborted) return;
        setData(null);
        setFailed(true);
      } finally {
        if (!signal.aborted) {
          setLoading(false);
          timer = window.setTimeout(poll, 5000);
        }
      }
    }
    document.addEventListener("visibilitychange", poll);
    void poll();
    return () => {
      document.removeEventListener("visibilitychange", poll);
      stop();
    };
  }, [api, site, refresh]);

  const queue = data?.queue;
  const { connection, state, tone, text } = details(data, failed, loading);
  const status = data?.connected ? "ready" : data?.enabled || failed ? "warning" : "";
  return (
    <section id="agent-queue" className="card" aria-labelledby="queue-heading">
      <div className="section-title">
        <div className="title-group">
          <h2 id="queue-heading">告警队列</h2>
          <span id="queue-connection" className={`badge ${status}`} role="status">{connection}</span>
        </div>
        <div className="title-group">
          <span className="muted">每 5 秒自动刷新</span>
          <button id="refresh-queue" className="secondary" disabled={loading} onClick={() => setRefresh(n => n + 1)}>
            <RefreshIcon/>刷新队列
          </button>
        </div>
      </div>
      <div id="queue-body" hidden={!data?.enabled}>
        <dl className="queue-metrics">
          <div>
            <dt id="queue-count-label">{data?.stale && "上次"}待回执 / 容量</dt>
            <dd>
              <strong id="queue-count">{queue?.pending_count ?? (data?.enabled ? "—" : "")}</strong>{" "}
              <span id="queue-capacity">{queue && `/ ${queue.capacity}`}</span>
              <progress id="queue-meter" aria-labelledby="queue-count-label" hidden={!queue}
                max={queue?.capacity} value={queue?.pending_count}
                className={data?.stale ? "expired" : queue?.sampling_paused ? "full" : ""}/>
            </dd>
          </div>
          <div><dt>Agent ID</dt><dd id="queue-agent">{data?.agent_id}</dd><dd id="queue-state" role="status">{state}</dd></div>
          <div><dt>最早待回执</dt><dd id="queue-oldest">{data?.enabled && timestamp(queue?.oldest_pending_at_ms)}</dd></div>
          <div><dt>最近告警</dt><dd id="queue-last">{data?.enabled && timestamp(queue?.last_alert_at_ms)}</dd></div>
        </dl>
        <details id="queue-details" hidden={!queue}>
          <summary>快照详情</summary>
          <dl className="queue-metrics">
            <div><dt>连接代次 / 快照序号</dt><dd id="queue-sequence">{queue && `${queue.boot_id} / ${queue.seq}`}</dd></div>
            <div><dt>回执超时</dt><dd id="queue-timeout">{queue && `${queue.ack_timeout_ms} ms`}</dd></div>
            <div><dt>Agent 上报时间</dt><dd id="queue-reported">{queue && timestamp(queue.reported_at_ms)}</dd></div>
            <div><dt>站点接收时间</dt><dd id="queue-received">{queue && timestamp(queue.received_at_ms)}</dd></div>
          </dl>
        </details>
      </div>
      <p id="queue-message" role="status" className={`message ${tone ?? ""}`}>{text}</p>
    </section>
  );
}

export function RefreshIcon() {
  return <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M17 8a7 7 0 1 0 0 4M17 3v5h-5"/></svg>;
}
