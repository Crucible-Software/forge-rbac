import React, { useEffect, useRef, useState } from 'react'
import {
  AbstractUIElementStore,
  ComponentMeta,
  ComponentProps,
  ComponentStoreDelegate,
  PComponent,
  PropertyTree,
} from '@inductiveautomation/perspective-client'
import { CreditCard, KeyRound, ShieldAlert, ShieldCheck, UserCheck, X } from 'lucide-react'
import '@/shared/theme.css'
import './rbac.css'
import {
  EscalationRequest,
  RbacClientDelegate,
  rbacRuntime,
} from '@/core/rbacStore'

export const RBAC_ESCALATION_HOST_TYPE = 'forge.rbac.escalation-host'

export interface EscalationHostProps {
  title?: string
  authModes?: Array<'badge' | 'credentials'>
  reasonPresets?: string[]
  allowZoneUnlock?: boolean
  defaultZoneTtlSec?: number
  enableTier2Overlay?: boolean
}

export function EscalationHostComponent({
  props,
  emit,
  componentEvents,
}: ComponentProps<EscalationHostProps>) {
  const [activeReq, setActiveReq] = useState<EscalationRequest | null>(null)
  const [authMode, setAuthMode] = useState<'badge' | 'credentials'>('badge')
  const [badgeValue, setBadgeValue] = useState('')
  const [identifier, setIdentifier] = useState('')
  const [secret, setSecret] = useState('')
  const [reason, setReason] = useState('')
  const [zoneUnlock, setZoneUnlock] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')
  const badgeInputRef = useRef<HTMLInputElement | null>(null)

  const enabledModes: Array<'badge' | 'credentials'> =
    Array.isArray(props.authModes) && props.authModes.length > 0
      ? props.authModes
      : ['badge', 'credentials']
  const presets = Array.isArray(props.reasonPresets) ? props.reasonPresets : []

  useEffect(() => {
    return rbacRuntime.subscribeEscalation((req) => {
      setActiveReq(req)
      setAuthMode(enabledModes[0] || 'badge')
      setBadgeValue('')
      setIdentifier('')
      setSecret('')
      setReason('')
      setZoneUnlock(Boolean(req.zoneUnlock && props.allowZoneUnlock !== false))
      setErrorMsg('')
      setSubmitting(false)
    })
  }, [enabledModes, props.allowZoneUnlock])

  useEffect(() => {
    if (!activeReq) return
    if (authMode === 'badge') {
      window.setTimeout(() => badgeInputRef.current?.focus(), 30)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        handleCancel()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [activeReq, authMode])

  const handleCancel = () => {
    if (activeReq) {
      activeReq.onDenied?.('Cancelled by operator')
      componentEvents.fireComponentEvent('onEscalationDenied', {
        permission: activeReq.permission,
        scope: activeReq.scope,
        reason: 'Cancelled',
      })
    }
    setActiveReq(null)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeReq || submitting) return
    if (activeReq.requireReason !== false && !reason.trim()) {
      setErrorMsg('Please enter or select a reason for this override.')
      return
    }
    setSubmitting(true)
    setErrorMsg('')
    try {
      const res = await rbacRuntime.verifyEscalation({
        authMode,
        badgePayload: badgeValue,
        identifier,
        secret,
        permission: activeReq.permission,
        scope: activeReq.scope,
        reason: reason.trim(),
        zoneUnlock,
        ttlSec: Math.min(
          props.defaultZoneTtlSec || 300,
          activeReq.maxZoneTtlSec || props.defaultZoneTtlSec || 300,
        ),
        subjectOverride: activeReq.subjectOverride,
      })
      if (res.approved && res.token) {
        activeReq.onApproved?.(res.token)
        componentEvents.fireComponentEvent('onEscalationApproved', {
          tokenId: res.token.tokenId,
          approver: res.token.approver,
          permission: res.token.permission,
          scope: res.token.scope,
          reason: res.token.reason,
        })
        setActiveReq(null)
      } else {
        setErrorMsg(res.message || 'Verification failed')
        componentEvents.fireComponentEvent('onEscalationDenied', {
          permission: activeReq.permission,
          scope: activeReq.scope,
          reason: res.message || 'Verification failed',
        })
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      {...emit({ classes: ['forge-root', 'forge-rbac-escalation-host'] })}
      data-testid="forge-rbac-escalation-host"
      style={{ width: 0, height: 0, overflow: 'visible' }}
    >
      {activeReq && (
        <div
          className="forge-rbac-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={props.title || 'Supervisor Override Required'}
          data-testid="forge-rbac-escalation-modal"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) handleCancel()
          }}
        >
          <form className="forge-root forge-rbac-modal" onSubmit={handleSubmit}>
            <div className="forge-rbac-modal-header">
              <div className="forge-rbac-modal-title-row">
                <span className="forge-rbac-modal-badge">
                  <KeyRound size={16} />
                </span>
                <div>
                  <div className="forge-rbac-modal-title">
                    {props.title || 'Supervisor Override Required'}
                  </div>
                  <div className="forge-rbac-modal-sub">
                    Verify an authorized supervisor to approve this action
                  </div>
                </div>
              </div>
              <button
                type="button"
                className="forge-rbac-close"
                aria-label="Close escalation dialog"
                data-testid="forge-rbac-escalation-close"
                onClick={handleCancel}
              >
                <X size={16} />
              </button>
            </div>

            <div className="forge-rbac-context-card">
              <div className="forge-rbac-ctx-row">
                <span>Permission</span>
                <code>{activeReq.permission}</code>
              </div>
              <div className="forge-rbac-ctx-row">
                <span>Asset Scope</span>
                <code>{activeReq.scope}</code>
              </div>
              {activeReq.approverRoles && activeReq.approverRoles.length > 0 && (
                <div className="forge-rbac-ctx-row">
                  <span>Approver Roles</span>
                  <div className="forge-rbac-role-list">
                    {activeReq.approverRoles.map((r) => (
                      <span key={r} className="forge-rbac-role-chip">
                        {r}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {enabledModes.length > 1 && (
              <div className="forge-rbac-mode-tabs" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={authMode === 'badge'}
                  className={`forge-rbac-mode-tab ${authMode === 'badge' ? 'is-active' : ''}`}
                  data-testid="forge-rbac-tab-badge"
                  onClick={() => setAuthMode('badge')}
                >
                  <CreditCard size={13} />
                  <span>Badge Tap</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={authMode === 'credentials'}
                  className={`forge-rbac-mode-tab ${authMode === 'credentials' ? 'is-active' : ''}`}
                  data-testid="forge-rbac-tab-credentials"
                  onClick={() => setAuthMode('credentials')}
                >
                  <UserCheck size={13} />
                  <span>IdP Credentials</span>
                </button>
              </div>
            )}

            <div className="forge-rbac-modal-body">
              {authMode === 'badge' ? (
                <label className="forge-rbac-field">
                  <span className="forge-rbac-label">Tap Supervisor Badge (RFID / Keyboard Wedge)</span>
                  <input
                    ref={badgeInputRef}
                    type="password"
                    autoComplete="off"
                    className="forge-rbac-input is-badge"
                    placeholder="Ready for badge tap..."
                    value={badgeValue}
                    data-testid="forge-rbac-badge-input"
                    onChange={(e) => setBadgeValue(e.target.value)}
                  />
                </label>
              ) : (
                <div className="forge-rbac-cred-grid">
                  <label className="forge-rbac-field">
                    <span className="forge-rbac-label">Supervisor Username or Email</span>
                    <input
                      type="text"
                      className="forge-rbac-input"
                      placeholder="supervisor@plant01.local"
                      value={identifier}
                      data-testid="forge-rbac-cred-user"
                      onChange={(e) => setIdentifier(e.target.value)}
                    />
                  </label>
                  <label className="forge-rbac-field">
                    <span className="forge-rbac-label">Password / PIN</span>
                    <input
                      type="password"
                      className="forge-rbac-input"
                      placeholder="Enter password or PIN"
                      value={secret}
                      data-testid="forge-rbac-cred-secret"
                      onChange={(e) => setSecret(e.target.value)}
                    />
                  </label>
                </div>
              )}

              <div className="forge-rbac-field">
                <span className="forge-rbac-label">
                  Override Reason {activeReq.requireReason !== false ? '*' : '(optional)'}
                </span>
                {presets.length > 0 && (
                  <div className="forge-rbac-presets">
                    {presets.map((p) => (
                      <button
                        key={p}
                        type="button"
                        className={`forge-rbac-preset-chip ${reason === p ? 'is-selected' : ''}`}
                        onClick={() => setReason(p)}
                      >
                        {p}
                      </button>
                    ))}
                  </div>
                )}
                <input
                  type="text"
                  className="forge-rbac-input"
                  placeholder="Document reason for Ignition & MES audit log..."
                  value={reason}
                  data-testid="forge-rbac-reason-input"
                  onChange={(e) => setReason(e.target.value)}
                />
              </div>

              {props.allowZoneUnlock !== false && (activeReq.maxZoneTtlSec ?? 300) > 0 && (
                <label className="forge-rbac-checkbox-row">
                  <input
                    type="checkbox"
                    checked={zoneUnlock}
                    data-testid="forge-rbac-zone-unlock-check"
                    onChange={(e) => setZoneUnlock(e.target.checked)}
                  />
                  <span>
                    Unlock this zone for{' '}
                    {Math.round((Math.min(props.defaultZoneTtlSec || 300, activeReq.maxZoneTtlSec || 300)) / 60)}{' '}
                    min (instead of single action)
                  </span>
                </label>
              )}

              {errorMsg && (
                <div className="forge-rbac-error" data-testid="forge-rbac-escalation-error">
                  <ShieldAlert size={14} />
                  <span>{errorMsg}</span>
                </div>
              )}
            </div>

            <div className="forge-rbac-modal-footer">
              <button
                type="button"
                className="forge-rbac-btn is-subtle"
                data-testid="forge-rbac-escalation-cancel"
                onClick={handleCancel}
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="forge-rbac-btn is-primary"
                data-testid="forge-rbac-escalation-submit"
              >
                <ShieldCheck size={14} />
                <span>{submitting ? 'Verifying…' : 'Approve Override'}</span>
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}

export class EscalationHostMeta implements ComponentMeta {
  getComponentType(): string {
    return RBAC_ESCALATION_HOST_TYPE
  }

  getViewComponent(): PComponent {
    return EscalationHostComponent as PComponent
  }

  getDefaultSize(): { width: number; height: number } {
    return { width: 24, height: 24 }
  }

  createDelegate(component: AbstractUIElementStore): ComponentStoreDelegate | undefined {
    return new RbacClientDelegate(component)
  }

  getPropsReducer(tree: PropertyTree): EscalationHostProps {
    return {
      title: tree.readString('title', 'Supervisor Override Required'),
      authModes: (tree.read('authModes', ['badge', 'credentials']) as Array<'badge' | 'credentials'>) || [
        'badge',
        'credentials',
      ],
      reasonPresets: (tree.read('reasonPresets', []) as string[]) || [],
      allowZoneUnlock: tree.readBoolean('allowZoneUnlock', true),
      defaultZoneTtlSec: tree.readNumber('defaultZoneTtlSec', 300),
      enableTier2Overlay: tree.readBoolean('enableTier2Overlay', false),
    }
  }
}
