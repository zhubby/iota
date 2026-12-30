import { useCallback, useEffect, useRef, useState } from 'react'
import { errorMessage, type PanelProps } from '../../api'
import { mergeSnapshot, type Row, type Snapshot, type Workbench } from './model'

export function useDevices({ active, actor, api, notify }: PanelProps) {
  const [snapshot, setSnapshot] = useState<{ rows: Row[], updated: string }>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [interval, setInterval] = useState(0)
  const [confirming, setConfirming] = useState(false)
  const request = useRef<AbortController | null>(null)
  const previous = useRef<Row[]>([])
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const refresh = useCallback(async () => {
    if (!active || !actor || request.current || confirming || document.hidden) return
    const current = new AbortController()
    request.current = current
    setLoading(true)
    const {signal} = current
    try {
      const [devices, workbench] = await Promise.all([
        api.get<Snapshot>('/devices', signal),
        actor.permissions.draft_read ? api.get<Workbench>('/workbench', signal) : null,
      ])
      signal.throwIfAborted()
      const rows = mergeSnapshot(actor, devices, workbench, previous.current)
      previous.current = rows
      setSnapshot({rows, updated: new Date().toLocaleTimeString('zh-CN', {hour12: false})})
      setError('')
    } catch (cause) {
      if (!signal.aborted) setError(errorMessage(cause))
      current.abort()
    } finally {
      if (request.current === current) {
        request.current = null
        setLoading(false)
      }
    }
  }, [active, actor, api, confirming])

  useEffect(() => {
    void refresh()
    return () => {
      request.current?.abort()
      request.current = null
      setLoading(false)
    }
  }, [refresh])

  useEffect(() => {
    if (!active) return
    function visibility() {
      if (document.hidden) request.current?.abort()
      else if (interval || !snapshot) void refresh()
    }
    document.addEventListener('visibilitychange', visibility)
    const timer = interval && !loading && !confirming ? window.setTimeout(refresh, interval * 1000) : undefined
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', visibility)
    }
  }, [active, snapshot, interval, loading, confirming, refresh])

  async function confirm(row: Row) {
    if (!active || !actor?.permissions.publish || confirming || row.catalog?.confirmed !== false) return
    setConfirming(true)
    notify('正在确认清单…')
    try {
      const { operation } = await api.post('/devices/' + encodeURIComponent(row.device_id) + '/confirm',
        { revision: row.manifest_revision })
      if (mounted.current) notify('清单已确认 · ' + row.device_id + operation)
    } catch (cause) {
      if (mounted.current) notify(errorMessage(cause), 'error')
    } finally {
      if (mounted.current) setConfirming(false)
    }
  }

  return { snapshot, loading, error, interval, setInterval, refresh, confirm, confirming }
}
