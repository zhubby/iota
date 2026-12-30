import { useEffect, useState, type FormEvent } from 'react';
import { ApiError, errorMessage, type PanelProps } from '../../api';
import { Composer } from './Composer';
import {
  readReference, validId, type Candidate, type CoolingSettings, type Draft, type Notice, type ReviewReference, type Run, type Workbench,
} from './model';
import { Review, Runs } from './Traces';
import './automation.css';

type MessageArea = 'draft' | 'compose' | 'publish' | 'runtime';
type Notices = Partial<Record<MessageArea, Notice>>;
const emptyRelease = { flow: '', approval: '' };
const policy = () => ({ now_ms: Date.now(), policy_version: 'policy-v1' });

export function Automation({ active, actor, api }: PanelProps) {
  const [workbench, setWorkbench] = useState<Workbench | null>(null);
  const [workbenchError, setWorkbenchError] = useState('');
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [runError, setRunError] = useState('');
  const [version, setVersion] = useState(0);
  const [runVersion, setRunVersion] = useState(0);
  const [selection, setSelection] = useState<Draft | Candidate | null>(null);
  const [approved, setApproved] = useState(false);
  const [drafts, setDrafts] = useState<Draft[] | null>(null);
  const [release, setRelease] = useState(emptyRelease);
  const [selectedFlow, setSelectedFlow] = useState('');
  const [messages, setMessages] = useState<Notices>({});
  const [busy, setBusy] = useState(false);

  const permissions = actor?.permissions;
  const personal = Boolean(actor?.roles.length);
  const canRead = active && permissions?.draft_read;
  const candidate = selection && 'draft' in selection ? selection : null;
  const draft = selection && 'draft' in selection ? selection.draft : selection;
  const review = candidate?.review;
  const currentReport = !!review && candidate?.draft.simulation.report_id === review.report_id;
  const canShare = permissions?.draft_edit && personal && review?.eligible && currentReport;
  const canApprove = permissions?.approve && review?.eligible && !approved && (!personal || currentReport);
  const flows = permissions?.publish ? (workbench?.flows ?? []) : [];
  const flow = flows.find(item => item.release.flow_id === selectedFlow) ?? flows[0];

  useEffect(() => {
    if (!canRead || !actor) return;
    const controller = new AbortController();
    const { signal } = controller;
    setWorkbenchError('');
    setWorkbench(null);
    api.get<Workbench>('/workbench', signal).then(data => {
      if (signal.aborted) return;
      if (data.actor_id !== actor.actor_id) throw new Error('操作人已变更，请重新连接');
      if (data.flows.some(({ release }) => release.site_id !== actor.site_id || !validId(release.flow_id)
          || !Number.isSafeInteger(release.revision) || release.revision <= 0)) {
        throw new Error('无法核对本站流程和修订');
      }
      setWorkbench(data);
    }).catch(error => {
      if (!signal.aborted) setWorkbenchError(errorMessage(error));
    });
    return () => controller.abort();
  }, [actor, api, canRead, version]);

  useEffect(() => {
    if (!canRead || !actor) return;
    const controller = new AbortController();
    const { signal } = controller;
    setRunError('');
    api.get<Run[]>('/runs', signal).then(data => {
      if (signal.aborted) return;
      if (data.some(run => run.site_id !== actor.site_id)) throw new Error('运行记录与本站不匹配');
      setRuns(data);
    }).catch(error => {
      if (!signal.aborted) setRunError(errorMessage(error));
    });
    return () => controller.abort();
  }, [actor, api, canRead, version, runVersion]);

  function message(area: MessageArea, text: string, tone: Notice['tone'] = 'success') {
    setMessages(previous => ({ ...previous, [area]: { text, tone } }));
  }

  // One operation can change the candidate, invalidate its approval or consume an approval.
  // Keep those transitions mutually exclusive even when the user switches views.
  async function perform(area: MessageArea, action: () => Promise<void>) {
    if (busy || !canRead) return;
    setBusy(true);
    setMessages(previous => ({ ...previous, [area]: undefined }));
    try {
      await action();
    } catch (error) {
      if (area === 'draft' && error instanceof ApiError && error.status === 409) {
        choose(null);
        message('draft', '草稿修订或试跑报告已变化，请重新获取。', 'error');
      } else {
        message(area, errorMessage(error), 'error');
      }
    } finally {
      setBusy(false);
    }
  }

  function choose(next: Draft | Candidate | null) {
    if (next) {
      const record = 'draft' in next ? next.draft : next;
      if (record.site_id !== actor?.site_id || !validId(record.draft_id) || !validId(record.flow_id)
          || !Number.isSafeInteger(record.draft_revision) || record.draft_revision < 1) {
        throw new Error('无法核对草稿归属和修订');
      }
    }
    setSelection(next);
    setApproved(false);
    setRelease(emptyRelease);
    setMessages(previous => ({ runtime: previous.runtime }));
  }

  function compose(settings: CoolingSettings) {
    if (!permissions?.draft_edit) return;
    void perform('compose', async () => {
      choose(null);
      const { data, operation } = await api.post<Candidate>('/compose', settings);
      choose(data);
      setDrafts(null);
      message('compose', '草稿已生成并完成只读试跑' + operation);
    });
  }

  function loadDrafts() {
    void perform('draft', async () => {
      const items = await api.get<Draft[]>('/drafts');
      if (items.some(item => item.site_id !== actor?.site_id)) throw new Error('草稿列表与本站不匹配');
      setDrafts(items);
    });
  }

  function loadDraft(id: string) {
    if (!validId(id)) return;
    void perform('draft', async () => {
      choose(null);
      const record = await api.get<Draft>('/drafts/' + encodeURIComponent(id));
      if (record.draft_id !== id) throw new Error('草稿 ID 不匹配');
      choose(record);
      message('draft', '已读取草稿，重新试跑后可核对路径与差异。');
    });
  }

  function simulate({ draft_id, revision, report_id }: ReviewReference) {
    void perform('draft', async () => {
      const { data } = await api.post<Candidate>(`/drafts/${encodeURIComponent(draft_id)}/simulate`, { revision, report_id });
      if (data.draft.draft_id !== draft_id || data.draft.draft_revision !== revision
          || (report_id && data.review.report_id !== report_id)) {
        choose(null);
        throw new Error('草稿修订或试跑报告已变化，请重新获取。');
      }
      choose(data);
      message('draft', '试跑完成，请核对流程和读写点位');
    });
  }

  function reviewReference(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!permissions?.approve || !personal || busy) return;
    choose(null);
    const reference = readReference(String(new FormData(event.currentTarget).get('reference')));
    if (!reference) message('draft', '请粘贴完整的试跑引用。', 'error');
    else simulate(reference);
  }

  function approve() {
    if (!canApprove || !draft || !review) return;
    void perform('draft', async () => {
      const { data, operation } = await api.post<{approval_id: string}>(
        `/drafts/${encodeURIComponent(draft.draft_id)}/approve`,
        { draft_revision: draft.draft_revision, report_id: review.report_id, ...policy() },
      );
      setApproved(true);
      message('draft', `已审批${operation} · 流程 ID ${draft.flow_id} · 审批 ID ${data.approval_id}`);
      if (permissions.publish) setRelease({ flow: draft.flow_id, approval: data.approval_id });
    });
  }

  function publish(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!permissions?.publish) return;
    const id = release.flow.trim();
    const approval = release.approval.trim();
    if (!validId(id) || !approval) return message('publish', '请填写有效的流程 ID 和审批 ID', 'error');
    void perform('publish', async () => {
      const { data, operation } = await api.post<{flow_id: string; revision: number}>(
        `/flows/${encodeURIComponent(id)}/publish`, { approval_id: approval, ...policy() });
      setRelease(emptyRelease);
      message('publish', `已发布 · ${data.flow_id} · 修订 ${data.revision}${operation}`);
      setSelectedFlow(data.flow_id);
      setVersion(v => v + 1);
    });
  }

  function setPaused(paused: boolean) {
    if (!permissions?.publish || !flow || flow.paused === paused) return;
    const { flow_id, revision } = flow.release;
    if (!validId(flow_id)) return;
    void perform('runtime', async () => {
      const { operation } = await api.post(`/flows/${encodeURIComponent(flow_id)}/${paused ? 'pause' : 'resume'}`, { revision });
      message('runtime', `${flow_id} 已${paused ? '暂停' : '恢复'}${operation}`);
      setVersion(v => v + 1);
    });
  }

  return <section id="workspace" className="workspace" hidden={!active}>
    <div className="page-title">
      <h1>自动化</h1>
      <span id="execution-state" className={'badge' + (workbench?.run_published ? ' ready' : '')}>
        {!workbench ? (workbenchError ? '在线执行状态未知' : '正在读取状态…') : workbench.run_published ? '在线执行已开启' : '在线执行已关闭'}
      </span>
    </div>
    {workbenchError && <div className="toolbar" role="alert">
      <span className="message error">{workbenchError}</span>
      <button className="secondary" onClick={() => setVersion(v => v + 1)}>重新读取</button>
    </div>}
    <Composer enabled={!!permissions?.draft_edit} busy={busy} devices={workbench?.devices ?? []}
      message={messages.compose ?? null} onCompose={compose} />

    <section className="card" aria-labelledby="draft-heading">
      <div className="section-title">
        <h2 id="draft-heading">草稿、差异与审批</h2>
        <span id="draft-state" className="muted">{draft ? `${draft.draft_id} · 修订 ${draft.draft_revision}` : '暂无草稿'}</span>
      </div>
      <form id="review-form" className="toolbar" hidden={!permissions?.approve || !personal} onSubmit={reviewReference}>
        <label>复核他人草稿
          <input id="review-ref" name="reference" placeholder="粘贴编辑者提供的试跑引用"
            onChange={() => { if (selection) choose(null); }}
            autoComplete="off" disabled={busy} required />
        </label>
        <button type="submit" className="secondary" disabled={busy}>读取并试跑</button>
      </form>
      <div className="toolbar">
        <button id="load-drafts" className="secondary" disabled={busy} onClick={loadDrafts}>读取草稿</button>
        <button id="simulate-draft" className="secondary" disabled={busy || !draft}
          onClick={() => draft && simulate({ draft_id: draft.draft_id, revision: draft.draft_revision, report_id: review?.report_id })}>
          重新试跑
        </button>
        <button id="approve-draft" hidden={!permissions?.approve}
          disabled={busy || !canApprove} onClick={approve}>审批草稿</button>
      </div>
      <p id="draft-message" className={'message ' + (messages.draft?.tone ?? '')} role="status">{messages.draft?.text}</p>
      <div id="draft-list" className="data-list">
        {drafts?.length === 0 && <p className="muted">尚无持久化草稿</p>}
        {drafts?.map(item => (
          <button key={item.draft_id} className="secondary" disabled={busy} onClick={() => loadDraft(item.draft_id)}>
            {item.draft_id} · 修订 {item.draft_revision}
          </button>
        ))}
      </div>
      {candidate && <Review key={candidate.review.report_id} candidate={candidate} stale={personal && !currentReport} />}
      <label id="share-review" hidden={!canShare}>试跑引用 · 交给本站审批人复核指定修订
        <input id="share-ref" readOnly autoComplete="off" onClick={event => event.currentTarget.select()}
          value={canShare && candidate ? JSON.stringify({
            draft_id: candidate.draft.draft_id, revision: candidate.draft.draft_revision, report_id: candidate.review.report_id,
          }) : ''} />
      </label>
    </section>

    <section id="publish-panel" className="card" aria-labelledby="publish-heading" hidden={!permissions?.publish}>
      <div className="section-title"><h2 id="publish-heading">发布已审批流程</h2></div>
      <form id="publish-form" onSubmit={publish} autoComplete="off">
        <label>流程 ID<input id="release-flow" required value={release.flow} disabled={busy}
          onChange={e => setRelease({ ...release, flow: e.target.value })} /></label>
        <label>审批 ID<input id="release-approval" required value={release.approval} disabled={busy}
          onChange={e => setRelease({ ...release, approval: e.target.value })} /></label>
        <button id="publish-draft" type="submit" disabled={busy}>发布流程</button>
      </form>
      <p id="publish-message" className={'message ' + (messages.publish?.tone ?? '')} role="status">{messages.publish?.text}</p>
    </section>

    <section className="card" aria-labelledby="runtime-heading">
      <div className="section-title">
        <h2 id="runtime-heading">运行记录与控制</h2>
        <button id="refresh-runs" className="secondary" onClick={() => setRunVersion(v => v + 1)}>刷新运行</button>
      </div>
      <div id="flow-controls" className="toolbar" hidden={!flows.length}>
        <label>已发布流程
          <select id="active-flow" disabled={busy} value={flow?.release.flow_id ?? ''}
            onChange={e => setSelectedFlow(e.target.value)}>
            {flows.map(({ release: current, paused }) => (
              <option key={current.flow_id} value={current.flow_id}>
                {current.flow_id} · 修订 {current.revision} · {paused ? '已暂停' : '已启用'}
              </option>
            ))}
          </select>
        </label>
        <button id="pause-flow" className="secondary" disabled={busy || !flow || flow.paused}
          onClick={() => setPaused(true)}>暂停流程</button>
        <button id="resume-flow" className="secondary" disabled={busy || !flow?.paused}
          onClick={() => setPaused(false)}>恢复流程</button>
      </div>
      <p id="runtime-message" className={'message ' + (messages.runtime?.tone ?? '')} role="status">{messages.runtime?.text}</p>
      {runError && <p className="message error" role="alert">{runError}</p>}
      <Runs runs={runs} />
    </section>
  </section>;
}
