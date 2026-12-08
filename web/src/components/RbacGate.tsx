import React, { useMemo } from 'react'
import {
  AbstractUIElementStore,
  ComponentMeta,
  ComponentProps,
  ComponentStoreDelegate,
  PComponent,
  PropertyTree,
} from '@inductiveautomation/perspective-client'
import { KeyRound, Lock } from 'lucide-react'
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
  useRbacState,
  useRbacZoneContext,
} from '@/core/rbacStore'

export const RBAC_GATE_TYPE = 'forge.rbac.gate'

export interface RbacGateProps {
  permission?: string
  scope?: string
  mode?: 'auto' | DeniedMode
  showLockBadge?: boolean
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

export function RbacGateComponent({
  props,
  emit,
  store,
  children,
  componentEvents,
}: ComponentProps<RbacGateProps>) {
  const rbacState = useRbacState()
  const zoneCtx = useRbacZoneContext()

  const effectivePerm = joinDomainPermission(
    zoneCtx?.domain,
    props.permission || 'equipment.control',
    rbacState.snapshot,
  )
  const effectiveScope = normalizeScope(props.scope?.trim() || zoneCtx?.scope || '*')
  const effectiveSubject: PolicySubject = hasSubjectOverride(props.subjectOverride)
    ? { ...props.subjectOverride!, sessionId: rbacState.subject.sessionId }
    : hasSubjectOverride(zoneCtx?.subjectOverride)
      ? { ...zoneCtx!.subjectOverride!, sessionId: rbacState.subject.sessionId }
      : rbacState.subject

  const decision = useMemo(
    () =>
      evaluatePolicy(
        effectiveSubject,
        effectivePerm,
        effectiveScope,
        rbacState.snapshot,
        rbacState.activeTokens,
        Date.now(),
        rbacState.stale,
      ),
    [effectiveSubject, effectivePerm, effectiveScope, rbacState],
  )

  const resolvedMode: DeniedMode =
    props.mode && props.mode !== 'auto' ? props.mode : decision.onDenied

  if (!decision.allowed && resolvedMode === 'hide') {
    return (
      <div
        {...emit({ classes: ['forge-root', 'forge-rbac-gate', 'is-hidden'] })}
        data-testid="forge-rbac-gate"
        data-rbac-allowed="false"
        style={{ display: 'none' }}
      />
    )
  }

  const isDenied = !decision.allowed
  const isEscalatable = isDenied && resolvedMode === 'escalate'

  const handleCaptureClick = (e: React.MouseEvent) => {
    if (!isDenied) {
      componentEvents.fireComponentEvent('onAllowedAction', {
        permission: decision.permission,
        scope: decision.scope,
        overrideBy: decision.overrideBy ?? '',
      })
      return
    }
    e.preventDefault()
    e.stopPropagation()
    componentEvents.fireComponentEvent('onDeniedAttempt', {
      permission: decision.permission,
      scope: decision.scope,
      mode: resolvedMode,
      reason: decision.reason,
    })
    if (isEscalatable) {
      rbacRuntime.requestEscalation({
        permission: decision.permission,
        scope: decision.scope,
        requester: effectiveSubject.email || effectiveSubject.userName || 'operator',
        approverRoles: decision.approverRoles,
        requireReason: decision.requireReason,
        zoneUnlock: false,
        maxZoneTtlSec: decision.maxZoneTtlSec,
        subjectOverride: hasSubjectOverride(props.subjectOverride)
          ? props.subjectOverride
          : zoneCtx?.subjectOverride,
        onApproved: (tok) => {
          componentEvents.fireComponentEvent('onAllowedAction', {
            permission: decision.permission,
            scope: decision.scope,
            overrideBy: tok.approver,
            overrideTokenId: tok.tokenId,
          })
        },
      })
    }
  }

  return (
    <div
      {...emit({
        classes: [
          'forge-root',
          'forge-rbac-gate',
          isDenied ? `is-denied is-mode-${resolvedMode}` : 'is-allowed',
        ],
      })}
      data-testid="forge-rbac-gate"
      data-rbac-allowed={String(decision.allowed)}
      data-rbac-mode={resolvedMode}
      title={isDenied ? decision.reason : undefined}
      onClickCapture={handleCaptureClick}
    >
      <div className={`forge-rbac-gate-inner ${isDenied ? 'is-locked' : ''}`}>
        {props.viewPath ? (
          <EmbeddedPerspectiveView
            store={store}
            viewPath={props.viewPath}
            viewParams={props.viewParams}
            slotId="rbac-gate-view"
          />
        ) : React.Children.count(children) > 0 ? (
          children
        ) : (
          (store?.childComponents || []).map((child) =>
            React.createElement(child.Component, { key: child.addressPathString }),
          )
        )}
      </div>
      {isDenied && props.showLockBadge !== false && (
        <span
          className={`forge-rbac-gate-badge ${isEscalatable ? 'is-escalate' : ''}`}
          data-testid="forge-rbac-gate-badge"
          title={decision.reason}
        >
          {isEscalatable ? <KeyRound size={11} /> : <Lock size={11} />}
        </span>
      )}
    </div>
  )
}

export class RbacGateMeta implements ComponentMeta {
  isContainer = true

  getComponentType(): string {
    return RBAC_GATE_TYPE
  }

  getViewComponent(): PComponent {
    return RbacGateComponent as PComponent
  }

  getDefaultSize(): { width: number; height: number } {
    return { width: 160, height: 42 }
  }

  createDelegate(component: AbstractUIElementStore): ComponentStoreDelegate | undefined {
    return new RbacClientDelegate(component)
  }

  getPropsReducer(tree: PropertyTree): RbacGateProps {
    return {
      permission: tree.readString('permission', 'equipment.control'),
      scope: tree.readString('scope', ''),
      mode: tree.readString('mode', 'auto') as RbacGateProps['mode'],
      showLockBadge: tree.readBoolean('showLockBadge', true),
      viewPath: tree.readString('viewPath', ''),
      viewParams: (tree.read('viewParams', {}) as Record<string, unknown>) || {},
      subjectOverride: (tree.read('subjectOverride', {}) as PolicySubject) || {},
    }
  }
}
