import React, { createContext, useContext, useEffect, useState } from 'react'
import {
  AbstractUIElementStore,
  ComponentStoreDelegate,
  PlainObject,
} from '@inductiveautomation/perspective-client'
import {
  OverrideToken,
  PolicyDecision,
  PolicySnapshot,
  PolicySubject,
} from './policyEngine'

export interface EscalationRequest {
  permission: string
  scope: string
  requester?: string
  approverRoles?: string[]
  requireReason?: boolean
  zoneUnlock?: boolean
  maxZoneTtlSec?: number
  subjectOverride?: PolicySubject
  onApproved?: (token: OverrideToken) => void
  onDenied?: (reason: string) => void
}

export interface EscalationVerifyParams {
  authMode: 'badge' | 'credentials'
  badgePayload?: string
  identifier?: string
  secret?: string
  permission: string
  scope: string
  reason: string
  zoneUnlock: boolean
  ttlSec: number
  subjectOverride?: PolicySubject
}

export interface EscalationVerifyResult {
  approved: boolean
  message: string
  token?: OverrideToken
}

export interface RbacAuditEvent {
  id: string
  timestampEpochMs: number
  kind: string
  requester: string
  approver?: string
  permission?: string
  scope?: string
  viewPath?: string
  componentName?: string
  enforcement?: string
  allowed?: boolean
  reason?: string
  detail?: string
}

export interface RbacSessionState {
  snapshot: PolicySnapshot
  subject: PolicySubject
  activeTokens: OverrideToken[]
  auditEvents: RbacAuditEvent[]
  stale: boolean
  connected: boolean
}

const EMPTY_SNAPSHOT: PolicySnapshot = {
  schemaVersion: '1.0',
  version: 'uninitialized',
  roleHierarchy: {},
  roleAliases: {},
  permissions: [],
  roleGrants: [],
  userOverrides: [],
  targetBindings: [],
}

type StateListener = (state: RbacSessionState) => void
type EscalationListener = (req: EscalationRequest) => void

class RbacClientRuntime {
  private state: RbacSessionState = {
    snapshot: EMPTY_SNAPSHOT,
    subject: { authenticated: false, roles: [] },
    activeTokens: [],
    auditEvents: [],
    stale: false,
    connected: false,
  }

  private stateListeners = new Set<StateListener>()
  private escalationListeners = new Set<EscalationListener>()
  private activeDelegates = new Set<RbacClientDelegate>()
  private pendingVerifications = new Map<string, (res: EscalationVerifyResult) => void>()
  private reqCounter = 0

  getState(): RbacSessionState {
    return this.state
  }

  subscribe(listener: StateListener): () => void {
    this.stateListeners.add(listener)
    return () => this.stateListeners.delete(listener)
  }

  subscribeEscalation(listener: EscalationListener): () => void {
    this.escalationListeners.add(listener)
    return () => this.escalationListeners.delete(listener)
  }

  registerDelegate(delegate: RbacClientDelegate) {
    this.activeDelegates.add(delegate)
  }

  unregisterDelegate(delegate: RbacClientDelegate) {
    this.activeDelegates.delete(delegate)
  }

  applyServerState(payload: {
    snapshot?: PolicySnapshot
    subject?: PolicySubject
    activeTokens?: OverrideToken[]
    auditEvents?: RbacAuditEvent[]
    stale?: boolean
  }) {
    this.state = {
      snapshot: payload.snapshot || this.state.snapshot,
      subject: payload.subject || this.state.subject,
      activeTokens: Array.isArray(payload.activeTokens)
        ? payload.activeTokens
        : this.state.activeTokens,
      auditEvents: Array.isArray(payload.auditEvents)
        ? payload.auditEvents
        : this.state.auditEvents,
      stale: Boolean(payload.stale),
      connected: true,
    }
    this.emitState()
  }

  /** Used in unit tests or standalone previews without a live Gateway. */
  setLocalState(partial: Partial<RbacSessionState>) {
    this.state = { ...this.state, ...partial }
    this.emitState()
  }

  addLocalToken(token: OverrideToken) {
    const next = [...this.state.activeTokens.filter((t) => t.tokenId !== token.tokenId), token]
    this.state = { ...this.state, activeTokens: next }
    this.emitState()
  }

  revokeOverrides() {
    const delegate = this.firstDelegate()
    if (delegate) {
      delegate.fireEvent('rbac-revoke-override', {})
    }
    this.state = { ...this.state, activeTokens: [] }
    this.emitState()
  }

  requestEscalation(req: EscalationRequest) {
    this.escalationListeners.forEach((l) => l(req))
  }

  verifyEscalation(params: EscalationVerifyParams): Promise<EscalationVerifyResult> {
    const delegate = this.firstDelegate()
    if (!delegate) {
      // Standalone/unit-test local verifier fallback
      const ok =
        (params.authMode === 'badge' && Boolean(params.badgePayload?.trim())) ||
        (params.authMode === 'credentials' && Boolean(params.identifier?.trim()) && Boolean(params.secret))
      if (!ok) {
        return Promise.resolve({ approved: false, message: 'Enter supervisor badge or credentials' })
      }
      const approver = params.authMode === 'badge' ? `badge:${params.badgePayload}` : params.identifier || 'supervisor'
      const token: OverrideToken = {
        tokenId: `ovr-local-${Date.now()}`,
        sessionId: this.state.subject.sessionId || 'local',
        requester: params.subjectOverride?.email || this.state.subject.email || 'operator',
        approver,
        permission: params.permission,
        scope: params.scope,
        reason: params.reason,
        singleUse: !params.zoneUnlock,
        expiresAtEpochMs: Date.now() + (params.zoneUnlock ? params.ttlSec * 1000 : 120_000),
      }
      this.addLocalToken(token)
      return Promise.resolve({ approved: true, message: `Approved by ${approver}`, token })
    }

    const requestId = `esc-${++this.reqCounter}-${Date.now()}`
    return new Promise((resolve) => {
      const timer = window.setTimeout(() => {
        if (this.pendingVerifications.delete(requestId)) {
          resolve({ approved: false, message: 'Escalation verification timed out' })
        }
      }, 15_000)

      this.pendingVerifications.set(requestId, (res) => {
        window.clearTimeout(timer)
        if (res.approved && res.token) {
          this.addLocalToken(res.token)
        }
        resolve(res)
      })

      delegate.fireEvent('rbac-verify-escalation', {
        requestId,
        authMode: params.authMode,
        badgePayload: params.badgePayload || '',
        identifier: params.identifier || '',
        secret: params.secret || '',
        permission: params.permission,
        scope: params.scope,
        reason: params.reason,
        zoneUnlock: params.zoneUnlock,
        ttlSec: params.ttlSec,
        subjectOverride: (params.subjectOverride || {}) as unknown as PlainObject,
      })
    })
  }

  handleEscalationResult(payload: {
    requestId?: string
    approved?: boolean
    message?: string
    token?: OverrideToken
  }) {
    if (!payload.requestId) return
    const cb = this.pendingVerifications.get(payload.requestId)
    if (!cb) return
    this.pendingVerifications.delete(payload.requestId)
    cb({
      approved: Boolean(payload.approved),
      message: payload.message || '',
      token: payload.token,
    })
  }

  recordTier2AuditHit(payload: {
    permission: string
    scope: string
    viewPath: string
    componentName: string
    enforcement: 'audit' | 'enforce'
    allowed: boolean
  }) {
    const delegate = this.firstDelegate()
    if (delegate) {
      delegate.fireEvent('rbac-tier2-audit', payload as unknown as PlainObject)
    }
  }

  adminMutate(payload: Record<string, unknown>) {
    const delegate = this.firstDelegate()
    if (delegate) {
      delegate.fireEvent('rbac-admin-mutate', payload as unknown as PlainObject)
    }
  }

  private firstDelegate(): RbacClientDelegate | null {
    for (const d of this.activeDelegates) return d
    return null
  }

  private emitState() {
    this.stateListeners.forEach((l) => l(this.state))
  }
}

export const rbacRuntime = new RbacClientRuntime()

export function useRbacState(): RbacSessionState {
  const [state, setState] = useState<RbacSessionState>(() => rbacRuntime.getState())
  useEffect(() => rbacRuntime.subscribe(setState), [])
  return state
}

export class RbacClientDelegate extends ComponentStoreDelegate {
  constructor(component: AbstractUIElementStore) {
    super(component)
    rbacRuntime.registerDelegate(this)
    try {
      this.fireEvent('rbac-sync-request', {})
    } catch {
      // Ignore in test environments before mount
    }
  }

  handleEvent(eventName: string, eventObject: PlainObject): void {
    if (eventName === 'rbac-state-push') {
      rbacRuntime.applyServerState(eventObject as unknown as RbacSessionState)
    } else if (eventName === 'rbac-escalation-result') {
      rbacRuntime.handleEscalationResult(
        eventObject as unknown as {
          requestId?: string
          approved?: boolean
          message?: string
          token?: OverrideToken
        },
      )
    } else if (eventName === 'rbac-open-escalation') {
      const p = eventObject as Record<string, unknown>
      rbacRuntime.requestEscalation({
        permission: String(p.permission || ''),
        scope: String(p.scope || '*'),
        requester: String(p.requester || ''),
        zoneUnlock: Boolean(p.zoneUnlock),
      })
    }
  }
}

export interface RbacZoneContextValue {
  domain: string
  scope: string
  subjectOverride?: PolicySubject
  decision?: PolicyDecision
}

export const RbacZoneContext = createContext<RbacZoneContextValue | null>(null)

export function useRbacZoneContext(): RbacZoneContextValue | null {
  return useContext(RbacZoneContext)
}
