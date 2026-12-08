import { ComponentRegistry } from '@inductiveautomation/perspective-client'
import { RbacZoneComponent, RbacZoneMeta } from '@/components/RbacZone'
import { RbacGateComponent, RbacGateMeta } from '@/components/RbacGate'
import { EscalationHostComponent, EscalationHostMeta } from '@/components/EscalationHost'
import { RbacAdminMatrixComponent, RbacAdminMatrixMeta } from '@/components/RbacAdminMatrix'
import { evaluatePolicy, matchTargetBindings } from '@/core/policyEngine'
import { rbacRuntime } from '@/core/rbacStore'

export {
  RbacZoneComponent,
  RbacZoneMeta,
  RbacGateComponent,
  RbacGateMeta,
  EscalationHostComponent,
  EscalationHostMeta,
  RbacAdminMatrixComponent,
  RbacAdminMatrixMeta,
  evaluatePolicy,
  matchTargetBindings,
  rbacRuntime,
}

ComponentRegistry.register(new RbacZoneMeta())
ComponentRegistry.register(new RbacGateMeta())
ComponentRegistry.register(new EscalationHostMeta())
ComponentRegistry.register(new RbacAdminMatrixMeta())

// Optional zero-coupling global hook so sibling modules (e.g. forge-ui-kit) can query live RBAC state
if (typeof window !== 'undefined') {
  ;(window as unknown as Record<string, unknown>).ForgeRbacRuntime = {
    getState: () => rbacRuntime.getState(),
    subscribe: (fn: Parameters<typeof rbacRuntime.subscribe>[0]) => rbacRuntime.subscribe(fn),
    evaluate: (permission: string, scope?: string) => {
      const st = rbacRuntime.getState()
      return evaluatePolicy(st.subject, permission, scope, st.snapshot, st.activeTokens, Date.now(), st.stale)
    },
    requestEscalation: rbacRuntime.requestEscalation.bind(rbacRuntime),
    matchTargetBindings: (
      project: string,
      viewPath: string,
      componentType: string,
      componentName: string,
      styleClasses: string[],
    ) => matchTargetBindings(project, viewPath, componentType, componentName, styleClasses, rbacRuntime.getState().snapshot),
    recordTier2AuditHit: rbacRuntime.recordTier2AuditHit.bind(rbacRuntime),
  }
}
