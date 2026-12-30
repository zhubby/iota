import { useRef, useState, type RefObject } from 'react'
import { History } from './History'
import { ApiError, type PanelProps } from '../../api'
import { parsedPage } from '../admin/parsedPage'
import { requestId, statusLabels } from '../monitor/alerts'
import type { Handling } from '../monitor/Monitor'
import { time } from './metrics'
import {
  changes, deliveryReasons, kinds, levels, reasons, validCount, validId, validIncident, validLetter, validPolicy,
  type DeadLetter, type Id, type PolicyEntry, type SecurityIncident,
} from './recordsModel'

type Props = PanelProps & {
  handlingRef: RefObject<Handling | null>
  refreshKey: number
  onChange: () => void
}

function Deadline({label, due, escalation}: {label: string, due: number | null, escalation: number | null}) {
  if (escalation != null) return <span className="overdue">{label}超时升级 · {time(escalation)}</span>
  return due == null ? null : <span className="muted">{label}截止 · {time(due)}</span>
}

function IncidentRow({row, actor, handlingRef, onChange}: Props & {row: SecurityIncident}) {
  const {kind, severity, status, reference} = row
  const title = '#' + row.id + ' · ' + kinds.get(kind)
  const link = statusLabels.get(status) + ' · 详情'
  return <>
    <div>
      <strong>{title}</strong>
      <span className="muted">建立 {time(row.opened_at_ms)}
        {row.last_at_ms > row.opened_at_ms && ' · 最近 ' + time(row.last_at_ms)} · {row.occurrences} 次
        {kind === 'policy_rejected' && validId(reference) && ' · 策略审计 #' + reference}
        {['auth_failure', 'notification_failure'].includes(kind) && validCount(reference) && ' · 认证窗口 ' + time(reference)}
      </span>
      <span className="muted">值班人员 · {row.assignee_id ?? '未分派'}</span>
      <Deadline label="确认" due={status === 'open' ? row.ack_due_at_ms : null} escalation={row.escalated_at_ms}/>
      <Deadline label="结案" due={status === 'acknowledged' ? row.resolution_due_at_ms : null} escalation={row.resolution_escalated_at_ms}/>
    </div>
    <span className={'badge ' + (severity === 'high' ? 'warning' : severity === 'critical' ? 'critical' : '')}>{levels.get(severity)}</span>
    {['archive_failure', 'notification_failure'].includes(kind) && (row.recovered_at_ms == null ?
      <span className="badge warning">尚未恢复</span> : <span className="badge ready">已恢复 · {time(row.recovered_at_ms)}</span>)}
    <button className={'handling-link ' + status} aria-label={title + ' · ' + link}
      onClick={() => actor && handlingRef.current?.open(row, actor.permissions, actor.actor_id,
        {timestamp: time, refreshList: onChange, incident: title})}>{link}</button>
  </>
}

type Receipt = { id: Id, incident_id: Id, request_id: string, actor_id: string, recorded_at_ms: number }

function DeadLetters(props: Props) {
  const {actor, active, api, onChange} = props
  const allowed = actor?.permissions.alert_handle
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState({text: '', tone: ''})
  const [version, setVersion] = useState(0)
  const retries = useRef(new Map<Id, string>())

  async function retry(row: DeadLetter) {
    if (!active || !allowed || !row.retryable || saving) return
    const {id, incident_id} = row
    if (!window.confirm('将死信 #' + id + ' 重新加入原目标的投递队列？接收方可能重复收到这条通知。')) return
    const request_id = retries.current.get(id) ?? requestId()
    retries.current.set(id, request_id)
    setSaving(true)
    setMessage({text: '正在重新排队…', tone: ''})
    try {
      const {data, operation} = await api.post<Receipt>('/security/dead-letters/' + id + '/retry', {request_id}, parsedPage)
      if (data?.id !== id || data.incident_id !== incident_id || data.request_id !== request_id ||
          data.actor_id !== actor.actor_id || !validCount(data.recorded_at_ms)) throw new Error()
      setMessage({text: '死信 #' + id + ' 已重新排队。请核对投递结果和安全事件 #' + incident_id + operation, tone: 'success'})
    } catch (error) {
      const failure = error instanceof ApiError ? error : null
      if (failure && [404, 409].includes(failure.status)) {
        setMessage({text: '死信 #' + id + ' 或通知目标已变化，请核对最新队列。' + failure.operation, tone: 'error'})
      } else if (failure?.code === 'outcome_unknown') {
        setMessage({text: failure.message, tone: 'error'})
      } else if (failure && failure.status >= 400 && failure.status < 500) {
        setMessage({text: '重新排队被拒绝，请核对权限与最新记录。' + failure.operation, tone: 'error'})
      } else {
        setMessage({text: failure?.code === 'audit_unavailable' ? failure.message :
          '无法确认重新排队结果。再次点击同一条死信可安全重试。', tone: 'error'})
        return
      }
    } finally {
      setSaving(false)
    }
    retries.current.delete(id)
    setVersion(v => v + 1)
    onChange()
  }

  return <History<DeadLetter> key={version} {...props} name="dead-letters" title="通知死信" valid={validLetter}
    access={allowed ? '仅可向原目标重试' : '仅查看记录'}
    message={<p id="retry-message" role="status" className={'message ' + message.tone}>{message.text}</p>}>
    {row => <>
      <div><strong>死信 #{row.id} · {deliveryReasons.get(row.reason)} · 累计尝试 {row.attempts} 次</strong>
        <span className="muted">{row.escalation_stage === 'ack' ? '确认超时通知' :
          row.escalation_stage === 'resolution' ? '结案超时通知' : '异常认证通知'} · 安全事件 #{row.incident_id}
          {row.escalation_stage ? ' · 事件建立 ' : ' · 认证窗口 '}{time(row.first_at_ms)}</span>
        <span className="muted">触发 {time(row.triggered_at_ms)} · 转为死信 {time(row.dead_at_ms)}</span>
      </div>
      {!row.retryable ? <span className="badge warning">通知已停用或目标已变更</span> :
        allowed && <button aria-label={'手动重试死信 #' + row.id} disabled={saving} onClick={() => retry(row)}>手动重试</button>}
    </>}
  </History>
}

export function Records(props: Props) {
  return <>
    <History<SecurityIncident> {...props} name="incidents" title="安全事件" valid={validIncident}
      access={props.actor?.permissions.alert_handle ? '可分派、确认和处理' : '仅查看记录'}>
      {row => <IncidentRow {...props} row={row}/>}
    </History>
    <DeadLetters {...props}/>
    <History<PolicyEntry> {...props} name="policy-audit" title="策略变更审计" valid={validPolicy}>
      {row => <>
        <div><strong>#{row.id} · {row.source === 'startup' ? '站点启动' : '热更新'}</strong>
          <span className="muted">{time(row.recorded_at_ms)} · 生效策略第 {row.revision} 版</span>
          {row.outcome === 'applied' && <span className="changes">{changes(row).map((line, index) =>
            <span key={index}>{line}</span>)}</span>}
        </div>
        {row.outcome === 'rejected' ? <span className="badge warning">已拒绝 · {reasons.get(row.reason)}</span> :
          <span className="badge ready">已应用</span>}
      </>}
    </History>
  </>
}
