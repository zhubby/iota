import { useState, type ReactNode } from 'react';
import type { Candidate, Run, Step, Trial } from './model';

const states = new Map([
  ['running', ['运行中', '']], ['paused', ['已暂停', '']],
  ['ended', ['已结束', 'ready']], ['alerted', ['已告警', 'warning']],
  ['error', ['试跑异常', 'critical']],
]);

const decisions = new Map([
  ['selected graph branch', '选择分支'],
  ['received graph input', '收到节点输入'],
  ['recorded action intent without device write', '记录动作意图'],
  ['acknowledgement without a pending action', '没有匹配的待确认动作'],
  ['acknowledgement belongs to another session', '回执属于其他会话'],
  ['uncertain acknowledgement without a pending action', '没有匹配的动作，结果未知'],
  ['uncertain acknowledgement belongs to another session', '其他会话返回了未知结果'],
  ['device cannot determine whether command was applied', '设备无法确认命令是否执行'],
]);

export function explain(reason: string) {
  return decisions.get(reason) ?? reason
    .replace(/^accepted report seq (\d+)$/, '接收报告 #$1')
    .replace(/^device acknowledged at report seq (\d+)$/, '设备回执引用报告 #$1')
    .replace(/^acknowledgement report seq (\d+) is not newer than baseline$/, '回执引用的报告 #$1 未超过发令前的序号');
}

function Timeline({ path }: { path: Step[] }) {
  const [limit, setLimit] = useState(50);
  if (!path.length) return <p className="muted">暂无节点记录</p>;
  return <>
    <ol className="trace-path">
      {path.slice(0, limit).map(({ at_ms, node_id, port, reason }, i) => (
        <li key={i}>
          <span className="trace-time">{at_ms} ms</span>
          <code>{node_id === '<input>' ? port : node_id + '.' + port}</code>
          <span>{explain(reason)}</span>
        </li>
      ))}
    </ol>
    <button type="button" className="secondary" hidden={limit >= path.length}
      onClick={() => setLimit(limit + 50)}>查看更多节点</button>
  </>;
}

interface TraceProps {
  title: string;
  status: string;
  description: string;
  path: Step[];
  simulation?: boolean;
  children?: ReactNode;
}

function Trace({ title, status, description, path, simulation, children }: TraceProps) {
  const [open, setOpen] = useState(false);
  const [state = '', ...result] = status.split(':');
  const [label, tone] = simulation && state === 'running'
    ? ['未到终态', 'warning'] : states.get(state) ?? [state || '未知状态', ''];
  return <details className="trace" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>
      <strong>{title}</strong>
      <span className={'badge ' + tone}>{label}</span>
      <span className="muted">{description}</span>
    </summary>
    {result.length > 0 && <p className={state === 'error' ? 'message error' : 'muted'}>{result.join(':')}</p>}
    {children}
    {open && <Timeline path={path} />}
  </details>;
}

function Trials({ title, items }: { title: string; items: Trial[] }) {
  if (!items.length) return null;
  return <>
    <h3>{title}</h3>
    {items.map(item => (
      <Trace key={item.name} title={item.name === '告警-only' ? '仅告警' : item.name}
        status={item.status} path={item.path} simulation
        description={`虚拟时间 ${item.at_ms} ms · ${item.actions} 次动作意图`} />
    ))}
  </>;
}

function Source({ draft, review }: Candidate) {
  const [open, setOpen] = useState(false);
  const { changes, reads, writes, cases } = review;
  return <details id="review-source" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>查看版本差异与路径 JSON</summary>
    {open && <div className="split">
      <div>
        <h3>版本差异</h3>
        <pre className="code" id="draft-diff">{JSON.stringify({ changes, reads, writes, flow: draft.flow }, null, 2)}</pre>
      </div>
      <div>
        <h3>只读路径预览</h3>
        <pre className="code" id="path-preview">
          {JSON.stringify(cases.map(({ name, status, actions, path }) => ({ name, status, actions, path })), null, 2)}
        </pre>
      </div>
    </div>}
  </details>;
}

export function Review({ candidate, stale }: { candidate: Candidate; stale: boolean }) {
  const { review } = candidate;
  return <>
    <div id="review-results">
      <dl className="trace-facts">
        <div><dt>读取点位</dt><dd>{review.reads.join('、') || '无'}</dd></div>
        <div><dt>拟写入点位</dt><dd>{review.writes.join('、') || '无'}</dd></div>
        <div><dt>审批条件</dt><dd>{stale ? '报告已变化' : review.eligible ? '可提交审批' : '未满足'}</dd></div>
      </dl>
      {stale && <p className="message warning">本次试跑与草稿记录的报告不一致，请由编辑者重新生成草稿。</p>}
      {review.diagnostics.map((diagnostic, i) => <p key={i} className="message error">{diagnostic}</p>)}
      {review.cases.some(item => item.status === 'running') &&
        <p className="message warning">部分案例在输入结束时仍未到终态。请核对触发条件、采样间隔和动作证据。</p>}
      <Trials title="草稿试跑" items={review.cases} />
      <Trials title="已发布版本试跑" items={review.baseline} />
    </div>
    <Source {...candidate} />
  </>;
}

export function Runs({ runs }: { runs: Run[] | null }) {
  return <div id="runs-list" className="data-list">
    {runs?.length === 0 && <p className="muted">尚无运行记录</p>}
    {runs?.map(run => (
      <Trace key={run.run_id} title={`${run.flow_id} · 修订 ${run.revision}`}
        status={run.state} path={run.path}
        description={`${run.run_id} · ${run.path.length} 个步骤 · ${run.command_ids.length} 条命令`}>
        <dl className="trace-facts">
          <div><dt>开始时刻</dt><dd>{run.started_at_ms} ms</dd></div>
          <div><dt>触发事件</dt><dd>{run.trigger_event_id == null ? '无' : '#' + run.trigger_event_id}</dd></div>
          <div><dt>最后消费事件</dt><dd>#{run.last_event_id}</dd></div>
          <div><dt>命令 ID</dt><dd>{run.command_ids.join('、') || '无'}</dd></div>
        </dl>
      </Trace>
    ))}
  </div>;
}
