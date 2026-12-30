import { useCallback, useEffect, useImperativeHandle, useRef, useState, type Ref } from "react";
import { errorMessage, type PanelProps } from "../../api";
import {
  alertsPath, events, parseAlerts, readFilters, statusLabels, timestamp, validPage,
  type Alert, type AlertPage, type Cursor, type Filters, type Grants, type Revision,
} from "./alerts";
import { Queue, RefreshIcon } from "./Queue";
import "./monitor.css";
import { HandlingDialog, type Selection } from "./HandlingDialog";

export { statusLabels, requestId } from "./alerts";

export type Incident = Revision & {
  id: number | bigint;
  opened_at_ms: number;
  assignment_revision: number;
  assignee_id: string | null;
};

export type Handling = {
  open(item: Incident, permissions: Grants, actor: string, options: {
    timestamp: (ms: number) => string;
    refreshList: () => void;
    incident: string;
  }): void;
  close(): void;
};

type MonitorProps = PanelProps & { securityActive: boolean; handlingRef: Ref<Handling> };
const defaults: Filters = { limit: "50" };
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;

export function Monitor({ active, actor, api, securityActive, handlingRef }: MonitorProps) {
  const [selected, setSelected] = useState<Selection | null>(null);
  useImperativeHandle(handlingRef, () => ({
    open(item, permissions, actor, { timestamp, refreshList, incident }) {
      setSelected({ item, permissions, actor, timestamp, refreshList, identity: incident });
    },
    close() { setSelected(null); },
  }), []);

  const visible = selected && actor && ("id" in selected.item ? securityActive : active);
  useEffect(() => {
    if (!visible) setSelected(null);
  }, [visible]);

  return <>
    <section id="agent-panel" className="workspace" aria-label="Linux Agent 监测" hidden={!active}>
      <div className="page-title"><h1>Linux Agent</h1></div>
      <Queue site={active ? actor?.site_id : undefined} api={api}/>
      <Alerts active={active} api={api} actor={actor} onOpen={setSelected}/>
    </section>
    <HandlingDialog api={api} selected={visible ? selected : null} onClose={() => setSelected(null)}
      key={visible ? selected.identity : "closed"}/>
  </>;
}

type Results = { page: AlertPage; filters: Filters; cursors: Cursor[] };
type AlertProps = Pick<PanelProps, "active" | "api" | "actor"> & { onOpen: (selection: Selection) => void };

function Alerts({ active, actor, api, onOpen }: AlertProps) {
  // Keep the last successful query separate from the form, including its cursor chain.
  const [result, setResult] = useState<Results | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const request = useRef<AbortController | null>(null);

  const query = useCallback(async (filters: Filters, cursors: Cursor[] = []) => {
    if (!actor) return;
    request.current?.abort();
    request.current = new AbortController();
    const { signal } = request.current;
    setError("");
    setLoading(true);
    try {
      const page = await api.get(alertsPath(filters, cursors.at(-1)), signal, parseAlerts);
      if (!validPage(page, actor)) throw new Error("告警数据无效");
      if (!signal.aborted) setResult({ page, filters, cursors });
    } catch {
      if (!signal.aborted) setError("告警查询失败，" + (result ? "已保留上次查询结果。" : "请稍后重试。"));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [actor, api, result]);

  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (active && !result) void query(defaults);
  }, [active, query, result]);

  const { page, filters = defaults, cursors = [] } = result ?? {};
  const items = page?.items ?? [];
  const next = page?.next_cursor;
  const empty = Object.keys(filters).length > 1 ? "没有符合条件的告警，请调整筛选条件。" : "本站暂无告警记录。";

  function open(item: Alert) {
    if (page) onOpen({
      item, permissions: page.permissions, actor: page.actor_id, identity: item.agent_id + " · " + item.code,
      timestamp, refreshList: () => void query(filters, cursors),
    });
  }

  return (
    <section id="agent-alerts" className="card" aria-labelledby="alerts-heading">
      <div className="section-title">
        <div className="title-group">
          <h2 id="alerts-heading">告警历史</h2>
          <span id="alert-zone" className="muted">本地时间 · {zone}</span>
        </div>
        <button id="refresh-alerts" className="secondary" title="按已查询的条件刷新并返回首页" onClick={() => query(filters)}>
          <RefreshIcon/>刷新列表
        </button>
      </div>
      <form id="alert-filters" onReset={() => query(defaults)} onSubmit={event => {
        event.preventDefault();
        try { void query(readFilters(event.currentTarget)); }
        catch (error) { setError(errorMessage(error)); }
      }}>
        <label>Agent ID<input id="alert-agent" name="agent_id" placeholder="全部 Agent" autoComplete="off"/></label>
        <label>告警码<input id="alert-code" name="code" list="alert-codes" placeholder="全部告警码" autoComplete="off"/></label>
        <datalist id="alert-codes">{Array.from(events, ([code, [name]]) => <option key={code} value={code}>{name}</option>)}</datalist>
        <label>开始时间<input id="alert-from" name="from" type="datetime-local"/></label>
        <label>结束时间（含该分钟）<input id="alert-to" name="to" type="datetime-local"/></label>
        <label>处理状态<select id="alert-status" name="status">
          <option value="">全部状态</option>
          {Array.from(statusLabels, ([status, label]) => <option key={status} value={status}>{label}</option>)}
        </select></label>
        <label>每页条数<input id="alert-limit" name="limit" type="number" required min="1" max="200" defaultValue={defaults.limit}/></label>
        <div className="filter-buttons">
          <button type="submit">查询</button>
          <button type="reset" className="secondary">重置</button>
        </div>
      </form>
      <p id="alert-message" role="status" className={error ? "message error" : "message"}>
        {error || (loading ? "正在查询告警…" : result && !items.length ? empty : "")}
      </p>
      <table id="alert-table" aria-labelledby="alerts-heading" hidden={!items.length}>
        <thead><tr>
          <th scope="col" aria-sort="descending">发生时间 ↓</th>
          <th scope="col">Agent ID</th><th scope="col">事件</th><th scope="col">告警码</th><th scope="col">处理状态</th>
        </tr></thead>
        <tbody id="alert-rows">
          {items.map(item => {
            const [name, tone] = events.get(item.code) ?? ["其他事件", "unknown"];
            const status = statusLabels.get(item.status);
            return <tr key={JSON.stringify([item.agent_id, item.code, String(item.occurred_at_ms)])}>
              <td>{timestamp(item.occurred_at_ms)}</td><td>{item.agent_id}</td>
              <td className={tone}>{name}</td><td>{item.code}</td>
              <td><button className={"handling-link " + item.status} aria-haspopup="dialog" disabled={loading}
                aria-label={status + "，查看 " + item.agent_id + " " + item.code + " 的告警详情"}
                onClick={() => open(item)}>{status}</button></td>
            </tr>;
          })}
        </tbody>
      </table>
      <div id="alert-pages" hidden={!cursors.length && !items.length}>
        <span id="page-info" className="muted" role="status">{page && `第 ${cursors.length + 1} 页 · 本页 ${items.length} 条`}</span>
        <div className="filter-buttons">
          <button id="prev-alerts" className="secondary" disabled={loading || !cursors.length}
            onClick={() => query(filters, cursors.slice(0, -1))}>上一页</button>
          <button id="next-alerts" className="secondary" disabled={loading || !next}
            onClick={() => next && query(filters, [...cursors, next])}>下一页</button>
        </div>
      </div>
    </section>
  );
}
