import { useState, type FormEvent } from 'react';
import type { CoolingSettings, Notice, Workbench } from './model';

interface ComposerProps {
  enabled: boolean;
  busy: boolean;
  devices: Workbench['devices'];
  message: Notice | null;
  onCompose: (settings: CoolingSettings) => void;
}

export function Composer({ enabled, busy, devices, message, onCompose }: ComposerProps) {
  const [alertOnly, setAlertOnly] = useState(false);
  const confirmed = devices.filter(d => d.confirmed);
  const sensors = confirmed.flatMap(d => d.points).filter(p => p.unit === '°C' && p.kind === 'number');
  const fans = confirmed.filter(d =>
    d.points.some(p => p.id === d.device_id + '/power' && p.writable && p.kind === 'boolean')
    && d.points.some(p => p.id === d.device_id + '/rpm' && p.unit === 'rpm' && p.kind === 'number'));

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!enabled || busy) return;
    const form = new FormData(event.currentTarget);
    const value = (name: string) => String(form.get(name) ?? '').trim();
    onCompose({
      flow_id: value('flow_id'), sensor: value('sensor'), fan: value('fan'),
      above: Number(value('above')), reset_below: Number(value('reset_below')),
      hold_ms: Number(value('hold_ms')), max_gap_ms: Number(value('max_gap_ms')),
      timeout_ms: Number(value('timeout_ms')), rpm: Number(value('rpm')), alert_only: alertOnly,
    });
  }

  return <section id="compose-panel" className="card" aria-labelledby="compose-heading" hidden={!enabled}>
    <div className="section-title">
      <h2 id="compose-heading">温控流程编排</h2>
      <span className="muted">只读试跑，不向设备发送指令</span>
    </div>
    <form id="compose-form" onSubmit={submit} autoComplete="off">
      <fieldset>
        <legend><span>01</span> 设备与点位</legend>
        <label>流程 ID<input id="flow-id" name="flow_id" defaultValue="cooling" required /></label>
        <label>温度点<input id="sensor" name="sensor" list="sensor-options" defaultValue="temperature" required /></label>
        <label>风扇设备<input id="fan" name="fan" list="fan-options" defaultValue="fan-01" readOnly={alertOnly} required={!alertOnly} /></label>
      </fieldset>
      <fieldset>
        <legend><span>02</span> 温度条件</legend>
        <label>触发温度（°C）<input id="above" name="above" type="number" defaultValue="35" step="0.1" required /></label>
        <label>复位温度（°C）<input id="reset-below" name="reset_below" type="number" defaultValue="30" step="0.1" required /></label>
        <label>保持时间（毫秒）<input id="hold-ms" name="hold_ms" type="number" defaultValue="10000" min="0" required /></label>
      </fieldset>
      <fieldset>
        <legend><span>03</span> 采样与验证</legend>
        <label>最大间隔（毫秒）<input id="max-gap-ms" name="max_gap_ms" type="number" defaultValue="5000" min="0" required /></label>
        <label>命令超时（毫秒）<input id="timeout-ms" name="timeout_ms" type="number" defaultValue="3000" min="0" readOnly={alertOnly} required={!alertOnly} /></label>
        <label>目标转速（rpm）<input id="rpm" name="rpm" type="number" defaultValue="800" min="0" readOnly={alertOnly} required={!alertOnly} /></label>
      </fieldset>
      <label className="check"><input id="alert-only" type="checkbox" checked={alertOnly}
        onChange={event => setAlertOnly(event.currentTarget.checked)} />只告警，不写入设备</label>
      <button type="submit" disabled={busy}>生成并试跑</button>
    </form>
    <datalist id="sensor-options">{sensors.map(p => <option key={p.id} value={p.id} />)}</datalist>
    <datalist id="fan-options">{fans.map(d => <option key={d.device_id} value={d.device_id} />)}</datalist>
    <p id="compose-message" className={'message ' + (message?.tone ?? '')} role="status">{message?.text}</p>
  </section>;
}
