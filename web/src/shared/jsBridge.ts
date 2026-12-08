import { useEffect, useRef } from 'react'
import {
  AbstractUIElementStore,
  ComponentStore,
  ComponentStoreDelegate,
  JsObject,
} from '@inductiveautomation/perspective-client'

export const MSG_CALL = 'forge-call'
export const MSG_JS_RUN = 'forge-js-run'
export const MSG_JS_RESOLVE = 'forge-js-resolve'
export const MSG_JS_ERROR = 'forge-js-error'

export type BridgeContextProvider = () => Record<string, unknown>

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor as new (
  ...args: string[]
) => (ctx: Record<string, unknown>, args: Record<string, unknown>) => Promise<unknown>

function sanitizeForJson(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === undefined || value === null) return null
  const t = typeof value
  if (t === 'boolean' || t === 'number' || t === 'string') {
    return Number.isNaN(value) ? null : value
  }
  if (value instanceof Date) return value.getTime()
  if (t === 'function' || t === 'symbol') return null
  if (t === 'bigint') return Number(value)
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeForJson(item, seen))
  }
  if (t === 'object') {
    if (seen.has(value as object)) return '[Circular]'
    seen.add(value as object)
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v !== 'function' && typeof v !== 'symbol' && v !== undefined) {
        out[k] = sanitizeForJson(v, seen)
      }
    }
    return out
  }
  return String(value)
}

/**
 * Browser-side ComponentStoreDelegate handling both:
 *   1. Typed method RPC (`forge-call`) invoked by idiomatic Python component methods
 *      like `flow.fitView()`, `chart.getDataURL()`, `map.flyTo(...)` — zero eval.
 *   2. Advanced raw JS escape hatch (`forge-js-run`) for `runJavaScriptAsync/Blocking`.
 */
export class ForgeBridgeDelegate extends ComponentStoreDelegate {
  private contextProvider: BridgeContextProvider = () => ({})

  constructor(component: AbstractUIElementStore) {
    super(component)
  }

  setContextProvider(provider: BridgeContextProvider): void {
    this.contextProvider = provider
  }

  handleEvent(eventName: string, eventObject: JsObject): void {
    const id = typeof eventObject?.id === 'string' ? eventObject.id : ''
    if (!id) return

    const args =
      eventObject?.args && typeof eventObject.args === 'object'
        ? (eventObject.args as Record<string, unknown>)
        : {}

    if (eventName === MSG_CALL) {
      const method = typeof eventObject?.method === 'string' ? eventObject.method : ''
      void this.invokeMethodAndReply(id, method, args)
      return
    }

    if (eventName === MSG_JS_RUN) {
      const code = typeof eventObject?.code === 'string' ? eventObject.code : ''
      void this.executeJsAndReply(id, code, args)
    }
  }

  private async invokeMethodAndReply(
    id: string,
    method: string,
    args: Record<string, unknown>,
  ): Promise<void> {
    try {
      const ctx = this.contextProvider()
      const fn = ctx[method]
      if (typeof fn !== 'function') {
        throw new Error(`Method '${method}' is not available on this component`)
      }
      const raw = await (fn as (a: Record<string, unknown>) => unknown)(args)
      this.fireEvent(MSG_JS_RESOLVE, {
        id,
        value: sanitizeForJson(raw),
      } as JsObject)
    } catch (err) {
      this.replyError(id, err)
    }
  }

  private async executeJsAndReply(
    id: string,
    code: string,
    args: Record<string, unknown>,
  ): Promise<void> {
    try {
      const ctx = this.contextProvider()
      const fn = new AsyncFunction('ctx', 'args', code)
      const raw = await fn(ctx, args)
      this.fireEvent(MSG_JS_RESOLVE, {
        id,
        value: sanitizeForJson(raw),
      } as JsObject)
    } catch (err) {
      this.replyError(id, err)
    }
  }

  private replyError(id: string, err: unknown): void {
    const error = err instanceof Error ? err : new Error(String(err))
    this.fireEvent(MSG_JS_ERROR, {
      id,
      name: error.name || 'Error',
      message: error.message || String(err),
      stack: error.stack || '',
    } as JsObject)
  }
}

export function useForgeBridge(
  store: ComponentStore | undefined,
  getContext: BridgeContextProvider,
): void {
  const providerRef = useRef(getContext)
  providerRef.current = getContext

  useEffect(() => {
    const delegate = store?.delegate
    if (delegate && delegate instanceof ForgeBridgeDelegate) {
      delegate.setContextProvider(() => providerRef.current())
      return () => {
        delegate.setContextProvider(() => ({}))
      }
    }
    return undefined
  }, [store])
}
