import React, { useEffect, useMemo, useState } from 'react'
import {
  AbstractUIElementStore,
  ComponentMeta,
  ComponentProps,
  ComponentStoreDelegate,
  PComponent,
  PropertyTree,
} from '@inductiveautomation/perspective-client'
import { Clock, KeyRound, Lock, ShieldCheck, ShieldOff } from 'lucide-react'
import '@/shared/theme.css'
import './rbac.css'
import { EmbeddedPerspectiveView } from '@/shared/EmbeddedPerspectiveView'
import {
  DeniedMode,
  evaluatePolicy,
  joinDomainPermission,
  normalizeScope,
  PolicySubject,
} from '@/core/policyEngine'
import {
  RbacClientDelegate,
  rbacRuntime,
  RbacZoneContext,
  useRbacState,
  useRbacZoneContext,
} from '@/core/rbacStore'

export const RBAC_ZONE_TYPE = 'forge.rbac.zone'

export interface RbacZoneProps {
  domain?: string
  writePermission?: string
  scope?: string
  onDenied?: DeniedMode
  allowZoneEscalation?: boolean
  bannerStyle?: 'compact' | 'full' | 'hidden'
  direction?: 'column' | 'row'
  gap?: string
  viewPath?: string
  viewParams?: Record<string, unknown>
  subjectOverride?: PolicySubject
}

function hasSubjectOverride(s?: PolicySubject): boolean {
  if (!s) return false
  return Boolean(
    s.authenticated !== undefined ||
      (s.roles && s.roles.length > 0) ||
      s.email ||
      s.userName,
  )
}

function formatCountdown(remainingMs: number): string {
  const totalSec = Math.max(0, Math.ceil(remainingMs / 1000))
  const m = Math.floor(totalSec / 60)
  const s = totalSec % 60
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

export function RbacZoneComponent({
  props,
  emit,
  store,
  children,
  componentEvents,
}: ComponentProps<RbacZoneProps>) {
  const rbacState = useRbacState()
  const parentCtx = useRbacZoneContext()
  const [nowMs, setNowMs] = useState(() => Date.now())

  const domain = props.domain?.trim() || parentCtx?.domain || 'equipment'
  const effectivePerm = joinDomainPermission(domain, props.writePermission || 'control', rbacState.snapshot)
  const effectiveScope = normalizeScope(
    props.scope && props.scope !== '*' ? props.scope : parentCtx?.scope || props.scope || '*',
  )
  const effectiveSubject: PolicySubject = hasSubjectOverride(props.subjectOverride)
    ? { ...props.subjectOverride!, sessionId: rbacState.subject.sessionId }
    : hasSubjectOverride(parentCtx?.subjectOverride)
      ? { ...parentCtx!.subjectOverride!, sessionId: rbacState.subject.sessionId }
      : rbacState.subject

  const decision = useMemo(
    () =>
      evaluatePolicy(
        effectiveSubject,
        effectivePerm,
        effectiveScope,
        rbacState.snapshot,
        rbacState.activeTokens,
        nowMs,
        rbacState.stale,
      ),
    [effectiveSubject, effectivePerm, effectiveScope, rbacState, nowMs],
  )

  // Tick every second while an escalation override countdown is active
  useEffect(() => {
    if (!decision.overrideExpiresAtMs) return
    const id = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [decision.overrideExpiresAtMs])

  useEffect(() => {
    componentEvents.fireComponentEvent('onDecisionChange', {
      allowed: decision.allowed,
      permission: decision.permission,
      scope: decision.scope,
      source: decision.source,
      overrideBy: decision.overrideBy ?? '',
    })
  }, [decision.allowed, decision.permission, decision.scope, decision.source, decision.overrideBy, componentEvents])

  const effectiveMode: DeniedMode = props.onDenied || decision.onDenied || 'readonly'
  const isDenied = !decision.allowed
  const isHidden = isDenied && effectiveMode === 'hide'
  const isLocked = isDenied && effectiveMode !== 'hide'
  const showBanner = props.bannerStyle !== 'hidden' && (isLocked || Boolean(decision.overrideBy))
  const canEscalateZone =
    props.allowZoneEscalation !== false && (decision.canEscalate || effectiveMode === 'escalate')

  const triggerZoneEscalation = () => {
    rbacRuntime.requestEscalation({
      permission: decision.permission,
      scope: decision.scope,
      requester: effectiveSubject.email || effectiveSubject.userName || 'operator',
      approverRoles: decision.approverRoles,
      requireReason: decision.requireReason,
      zoneUnlock: true,
      maxZoneTtlSec: decision.maxZoneTtlSec || 300,
      subjectOverride: hasSubjectOverride(props.subjectOverride) ? props.subjectOverride : undefined,
      onApproved: (tok) => {
        componentEvents.fireComponentEvent('onEscalationGranted', {
          tokenId: tok.tokenId,
          approver: tok.approver,
          permission: tok.permission,
          scope: tok.scope,
          reason: tok.reason,
        })
      },
    })
  }

  if (isHidden) {
    return (
      <div
        {...emit({ classes: ['forge-root', 'forge-rbac-zone', 'is-hidden'] })}
        data-testid="forge-rbac-zone"
        data-rbac-allowed="false"
        style={{ display: 'none' }}
      />
    )
  }

  const remainingMs = decision.overrideExpiresAtMs
    ? Math.max(0, decision.overrideExpiresAtMs - nowMs)
    : 0

  return (
    <RbacZoneContext.Provider
      value={{
        domain,
        scope: effectiveScope,
        subjectOverride: hasSubjectOverride(props.subjectOverride)
          ? props.subjectOverride
          : parentCtx?.subjectOverride,
        decision,
      }}
    >
      <div
        {...emit({
          classes: [
            'forge-root',
            'forge-rbac-zone',
            isLocked ? 'is-locked' : 'is-allowed',
            decision.overrideBy ? 'is-escalated' : '',
          ].filter(Boolean),
        })}
        data-testid="forge-rbac-zone"
        data-rbac-allowed={String(decision.allowed)}
        data-rbac-permission={decision.permission}
        data-rbac-scope={decision.scope}
      >
        {showBanner && (
          <div
            className={`forge-rbac-zone-banner ${
              decision.overrideBy ? 'is-override' : 'is-readonly'
            } ${props.bannerStyle === 'full' ? 'is-full' : ''}`}
            data-testid="forge-rbac-zone-banner"
          >
            <div className="forge-rbac-zone-banner-left">
              {decision.overrideBy ? (
                <>
                  <ShieldCheck size={14} className="forge-rbac-icon-override" />
                  <span>
                    <strong>Override active</strong> by {decision.overrideBy}
                  </span>
                  {remainingMs > 0 && (
                    <span className="forge-rbac-countdown" data-testid="forge-rbac-countdown">
                      <Clock size={11} />
                      <span>{formatCountdown(remainingMs)}</span>
                    </span>
                  )}
                </>
              ) : (
                <>
                  <ShieldOff size={14} className="forge-rbac-icon-locked" />
                  <span className="forge-rbac-zone-reason" title={decision.reason}>
                    <strong>View Only</strong> — {decision.reason}
                  </span>
                </>
              )}
            </div>
            <div className="forge-rbac-zone-banner-actions">
              {decision.overrideBy ? (
                <button
                  type="button"
                  className="forge-rbac-btn is-subtle"
                  data-testid="forge-rbac-zone-lock-now"
                  onClick={() => {
                    rbacRuntime.revokeOverrides()
                    componentEvents.fireComponentEvent('onEscalationRevoked', {
                      permission: decision.permission,
                      scope: decision.scope,
                    })
                  }}
                >
                  <Lock size={12} />
                  <span>Lock Now</span>
                </button>
              ) : (
                canEscalateZone && (
                  <button
                    type="button"
                    className="forge-rbac-btn is-escalate"
                    data-testid="forge-rbac-zone-escalate"
                    onClick={triggerZoneEscalation}
                  >
                    <KeyRound size={12} />
                    <span>Supervisor Override</span>
                  </button>
                )
              )}
            </div>
          </div>
        )}

        <div
          className={`forge-rbac-zone-body ${isLocked ? 'is-shielded' : ''}`}
          style={{
            flexDirection: props.direction === 'row' ? 'row' : 'column',
            gap: props.gap || '10px',
          }}
          aria-disabled={isLocked || undefined}
          onClickCapture={(e) => {
            if (!isLocked) return
            e.preventDefault()
            e.stopPropagation()
            if (effectiveMode === 'escalate' && canEscalateZone) {
              triggerZoneEscalation()
            }
          }}
        >
          {props.viewPath ? (
            <EmbeddedPerspectiveView
              store={store}
              viewPath={props.viewPath}
              viewParams={props.viewParams}
              slotId="rbac-zone-view"
            />
          ) : React.Children.count(children) > 0 ? (
            children
          ) : (
            (store?.childComponents || []).map((child) =>
              React.createElement(child.Component, { key: child.addressPathString }),
            )
          )}
        </div>
      </div>
    </RbacZoneContext.Provider>
  )
}

export class RbacZoneMeta implements ComponentMeta {
  isContainer = true

  getComponentType(): string {
    return RBAC_ZONE_TYPE
  }

  getViewComponent(): PComponent {
    return RbacZoneComponent as PComponent
  }

  getDefaultSize(): { width: number; height: number } {
    return { width: 480, height: 220 }
  }

  createDelegate(component: AbstractUIElementStore): ComponentStoreDelegate | undefined {
    return new RbacClientDelegate(component)
  }

  getPropsReducer(tree: PropertyTree): RbacZoneProps {
    return {
      domain: tree.readString('domain', 'equipment'),
      writePermission: tree.readString('writePermission', 'control'),
      scope: tree.readString('scope', '*'),
      onDenied: tree.readString('onDenied', 'readonly') as DeniedMode,
      allowZoneEscalation: tree.readBoolean('allowZoneEscalation', true),
      bannerStyle: tree.readString('bannerStyle', 'compact') as RbacZoneProps['bannerStyle'],
      direction: tree.readString('direction', 'column') as RbacZoneProps['direction'],
      gap: tree.readString('gap', '10px'),
      viewPath: tree.readString('viewPath', ''),
      viewParams: (tree.read('viewParams', {}) as Record<string, unknown>) || {},
      subjectOverride: (tree.read('subjectOverride', {}) as PolicySubject) || {},
    }
  }
}
