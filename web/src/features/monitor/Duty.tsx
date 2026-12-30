import { useEffect, useRef, useState } from "react";
import { ApiError, type SiteApi } from "../../api";
import { requestId } from "./alerts";
import { History, Message, type Notice, type RecordEntry } from "./History";
import type { Incident } from "./Monitor";

type Assignment = RecordEntry & { assignee_id: string | null };
type Change = { assignee_id: string | null; expected_revision: number; request_id: string };
type Props = {
  api: SiteApi;
  incident?: Incident;
  actor?: string;
  timestamp: (ms: number) => string;
  editable: boolean;
  saving: boolean;
  setSaving: (saving: boolean) => void;
  refreshList: () => void;
  refreshAudit: () => void;
};

const validAssignment = (entry: Assignment) => entry.assignee_id === null || typeof entry.assignee_id === "string";

// Assignment has an independent revision. Saving it must preserve any draft handling note.
export function Duty({ api, incident, actor, timestamp, editable, saving, setSaving, refreshList, refreshAudit }: Props) {
  const path = incident && "/security/incidents/" + incident.id + "/assignments";
  const [revision, setRevision] = useState(incident?.assignment_revision ?? 0);
  const [current, setCurrent] = useState(incident?.assignee_id ?? null);
  const [person, setPerson] = useState(current ?? "");
  const [people, setPeople] = useState<string[] | null>(null);
  const [blocked, setBlocked] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [version, setVersion] = useState(0);
  const retry = useRef<Change | null>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  useEffect(() => {
    if (!path || !editable) return;
    const controller = new AbortController();
    const { signal } = controller;
    api.get<{items: string[]}>("/security/on-call", signal).then(({ items }) => {
      if (!Array.isArray(items) || !items.every(id => typeof id === "string" && id)) throw new Error();
      if (!signal.aborted) setPeople(items);
    }).catch(() => {
      if (!signal.aborted) setNotice({ tone: "error", text: "无法读取值班人员，请重新打开详情。" });
    });
    return () => controller.abort();
  }, [api, editable, path]);

  function apply(entry: Assignment) {
    setRevision(entry.revision);
    setCurrent(entry.assignee_id);
    setPerson(entry.assignee_id ?? "");
    retry.current = null;
  }

  const assignee = person || null;
  const disabled = !editable || !people || blocked || saving;
  async function assign() {
    if (!path || disabled || assignee === current) return;
    if (retry.current?.assignee_id !== assignee) {
      retry.current = { assignee_id: assignee, expected_revision: revision, request_id: requestId() };
    }
    const change = retry.current;
    pending.current = new AbortController();
    const { signal } = pending.current;
    setSaving(true);
    setNotice({ text: "正在保存分派…" });
    try {
      const { data, operation } = await api.post<Assignment>(path, change, undefined, signal);
      if (signal.aborted) return;
      if (data?.request_id !== change.request_id || data.actor_id !== actor
        || data.assignee_id !== assignee || data.revision !== change.expected_revision + 1) throw new Error();
      apply(data);
      setNotice({ text: (assignee ? "已分派给 " + assignee : "已解除分派") + operation, tone: "success" });
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ApiError && (error.status === 409 || error.code === "outcome_unknown")) {
        setBlocked(true);
        setNotice({ tone: "error", text: error.code === "outcome_unknown" ? error.message
          : "分派、事件或值班资格已变更，本次未写入。请核对记录后重新打开详情。" });
        refreshAudit();
      } else if (error instanceof ApiError && error.status >= 400 && error.status < 500) {
        setNotice({ tone: "error", text: "分派被拒绝，请重新打开详情并核对可选人员。" });
      } else {
        setNotice({ tone: "error", text: error instanceof ApiError && error.code === "audit_unavailable"
          ? error.message : "分派结果未知。保持选择不变，再次保存即可安全重试。" });
        return;
      }
    } finally {
      if (!signal.aborted) setSaving(false);
    }
    refreshList();
    setVersion(v => v + 1);
  }

  return (
    <section id="incident-duty" aria-labelledby="duty-heading" hidden={!incident}>
      <h3 id="duty-heading">值班人员</h3>
      <span id="duty-current" className="muted">{incident && (current ?? "未分派") + " · 分派修订 " + revision}</span>
      <form id="duty-form" hidden={!incident || !editable || !people}
        onSubmit={event => { event.preventDefault(); void assign(); }}>
        <select id="duty-person" aria-label="选择值班人员" disabled={disabled} value={person} onChange={event => setPerson(event.target.value)}>
          {people && <>
            <option value="">{current ? "解除分派" : "请选择值班人员"}</option>
            {people.map(id => <option value={id} key={id}>{id}</option>)}
            {current && !people.includes(current) && <option value={current} disabled>{current}（已不可选）</option>}
          </>}
        </select>
        <button id="assign-incident" type="submit" className="secondary" disabled={disabled || assignee === current}>保存分派</button>
      </form>
      <Message id="duty-message" notice={notice}/>
      <details id="duty-history">
        <summary>分派记录</summary>
        <History<Assignment> key={version} assignments api={api} path={path} valid={validAssignment}
          onLatest={entry => {
            if (entry.revision > revision) {
              apply(entry);
              refreshList();
            }
          }}>
          {entry => <>
            #{entry.revision} · {entry.actor_id} {entry.assignee_id === null ? "解除分派" : "分派给 " + entry.assignee_id}
            <span className="muted">{timestamp(entry.recorded_at_ms)} · 请求 ID {entry.request_id}</span>
          </>}
        </History>
      </details>
    </section>
  );
}
