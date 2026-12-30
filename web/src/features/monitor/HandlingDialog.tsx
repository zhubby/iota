import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, errorMessage, type SiteApi } from "../../api";
import { requestId, statusLabels, timestamp, wireTimestamp, type Alert, type Grants, type Revision } from "./alerts";
import { History, Message, type Notice, type RecordEntry } from "./History";
import { Duty } from "./Duty";
import type { Incident } from "./Monitor";

export type Selection = {
  item: Alert | Incident;
  identity: string;
  permissions: Grants;
  actor: string;
  timestamp: (ms: number) => string;
  refreshList: () => void;
};

type Props = { api: SiteApi; selected: Selection | null; onClose: () => void };
const actions = new Map([
  ["acknowledge", "确认告警"], ["note", "添加记录"], ["resolve", "标记已处理"],
]);
type Audit = RecordEntry & Revision & { action: string; note: string };
type Change = { action: string; note: string; expected_revision: number; request_id: string };
const validAudit = (entry: Audit) => actions.has(entry.action) && typeof entry.note === "string"
  && entry.status === (entry.action === "resolve" ? "resolved" : "acknowledged");

// Both resources share human handling. This code never acknowledges an IPC packet or issues a device command.
export function HandlingDialog({ api, selected, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const note = useRef<HTMLTextAreaElement>(null);
  const pending = useRef<AbortController | null>(null);
  const retry = useRef<Change | null>(null);
  const [saving, setSaving] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [state, setState] = useState<Revision | undefined>(selected?.item);
  const [version, setVersion] = useState(0);
  const refreshAudit = () => setVersion(v => v + 1);

  useLayoutEffect(() => {
    const node = dialog.current;
    if (!node || !selected) return;
    node.showModal();
    return () => {
      pending.current?.abort();
      node.close();
    };
  }, [selected]);

  const item = selected?.item;
  const incident = item && "id" in item ? item : undefined;
  const alert = item && "agent_id" in item ? item : undefined;
  const base = incident ? "/security/incidents/" + incident.id : "/linux-agent/alerts";
  const key = alert && { agent_id: alert.agent_id, code: alert.code, occurred_at_ms: String(alert.occurred_at_ms) };
  const auditPath = selected?.permissions.audit_read ? base + "/audit" + (key ? "?" + new URLSearchParams(key) : "") : undefined;
  const editable = Boolean(selected?.permissions.alert_handle && state?.status !== "resolved");
  const open = state?.status === "open";
  const formatTime = selected?.timestamp ?? timestamp;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const button = (event.nativeEvent as SubmitEvent).submitter;
    if (!selected || !editable || !state || saving || blocked || !note.current || !(button instanceof HTMLButtonElement)) return;
    const action = button.value;
    if (!actions.has(action) || (action === "acknowledge") !== open) return;
    const value = note.current.value;
    if (!open && !value.trim()) {
      setNotice({ text: "请填写处理过程或结果。", tone: "error" });
      note.current.focus();
      return;
    }
    if (Array.from(value).length > 1000) {
      setNotice({ text: "处理说明不能超过 1000 字。", tone: "error" });
      return;
    }

    // A network retry replays the same request ID, original revision and exact timestamp.
    if (retry.current?.action !== action || retry.current.note !== value) {
      try {
        const identity = alert ? { ...key, occurred_at_ms: wireTimestamp(alert.occurred_at_ms) } : {};
        retry.current = { ...identity, action, note: value, expected_revision: state.revision, request_id: requestId() };
      } catch (error) {
        setNotice({ text: errorMessage(error), tone: "error" });
        return;
      }
    }
    const change = retry.current;
    pending.current = new AbortController();
    const { signal } = pending.current;
    setSaving(true);
    setNotice({ text: "正在提交…" });
    try {
      const { data, operation } = await api.post<Audit>(base + "/actions", change, undefined, signal);
      if (signal.aborted) return;
      if (data?.request_id !== change.request_id || data.action !== action || data.actor_id !== selected.actor
          || data.revision !== change.expected_revision + 1 || !validAudit(data)) throw new Error("操作结果未知");
      setState(data);
      retry.current = null;
      note.current.value = "";
      setNotice({ tone: "success", text: "已保存 · 修订 " + data.revision + operation });
      selected.refreshList();
      refreshAudit();
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ApiError && error.code === "audit_unavailable") {
        setNotice({ tone: "error", text: error.message });
      } else if (error instanceof ApiError && (error.status === 409 || error.code === "outcome_unknown")) {
        setBlocked(true);
        setNotice({ tone: "error", text: error.code === "outcome_unknown"
          ? error.message : "记录已变更，本次未写入。请核对最新记录后重新打开详情。" });
        selected.refreshList();
        refreshAudit();
      } else if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
        setNotice({ tone: "error", text: "提交被拒绝，请检查权限和处理说明。" });
        refreshAudit();
      } else {
        setNotice({ tone: "error", text: "提交结果未知。保持说明不变，再次点击相同操作即可安全重试。" });
      }
    } finally {
      if (!signal.aborted) setSaving(false);
    }
  }

  return (
    <dialog id="handling-dialog" aria-labelledby="handling-heading" className="card" ref={dialog}
      onCancel={event => { event.preventDefault(); if (!saving) onClose(); }}>
      <div className="section-title">
        <h2 id="handling-heading">{incident ? "安全事件详情" : "告警详情"}</h2>
        <button className="secondary" id="close-handling" disabled={saving} onClick={onClose}>关闭</button>
      </div>
      <div className="handling-summary">
        <strong id="handling-identity">{selected?.identity}</strong>
        <span id="handling-status" className="badge">{state && statusLabels.get(state.status) + " · 修订 " + state.revision}</span>
        <span id="handling-time" className="muted">{incident ? "事件建立 · " + formatTime(incident.opened_at_ms)
          : alert && "发生时间 · " + timestamp(alert.occurred_at_ms)}</span>
      </div>
      <Duty api={api} incident={incident} actor={selected?.actor} timestamp={formatTime} editable={editable}
        saving={saving} setSaving={setSaving} refreshList={() => selected?.refreshList()} refreshAudit={refreshAudit}/>
      <form id="handling-form" hidden={!editable} onSubmit={submit}>
        <label><span id="handling-label">{open ? "接手说明（选填）" : "处理说明（必填，最多 1000 字）"}</span>
          <textarea id="handling-note" ref={note} rows={3} readOnly={saving || blocked} autoComplete="off"
            placeholder="记录排查过程或处理结果，请勿填写凭据和个人信息"/>
        </label>
        <div className="handling-actions">
          <span id="handling-actor" className="muted">{selected && "操作人 · " + selected.actor}</span>
          <button id="ack-alert" type="submit" value="acknowledge" hidden={!open} disabled={saving || blocked}>
            {incident ? "确认事件" : "确认告警"}
          </button>
          <button id="note-alert" type="submit" value="note" hidden={open} disabled={saving || blocked} className="secondary">添加记录</button>
          <button id="resolve-alert" type="submit" value="resolve" hidden={open} disabled={saving || blocked}>标记已处理</button>
        </div>
      </form>
      <Message id="handling-message" notice={notice}/>
      <section aria-labelledby="audit-heading" id="alert-audit">
        <div className="section-title">
          <h3 id="audit-heading">处理记录</h3>
          <span className="muted">按修订号倒序</span>
        </div>
        <History<Audit> key={version} api={api} path={auditPath} valid={validAudit}
          disabledMessage={selected ? "当前身份没有查看处理记录的权限。" : ""}
          onLatest={entry => {
            if (state && entry.revision > state.revision) {
              setState(entry);
              selected?.refreshList();
            }
          }}>
          {entry => <>
            <strong>#{entry.revision} · {incident && entry.action === "acknowledge" ? "确认事件" : actions.get(entry.action)}</strong>
            <span className="muted">{entry.actor_id} · {formatTime(entry.recorded_at_ms)}</span>
            <p>{entry.note}</p><small>请求 ID {entry.request_id}</small>
          </>}
        </History>
      </section>
    </dialog>
  );
}
