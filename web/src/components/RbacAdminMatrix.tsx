import React, { useMemo, useState } from 'react'
import {
  AbstractUIElementStore,
  ComponentMeta,
  ComponentProps,
  ComponentStoreDelegate,
  PComponent,
  PropertyTree,
} from '@inductiveautomation/perspective-client'
import {
  Activity,
  Check,
  Eye,
  FlaskConical,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  UserCog,
  X,
} from 'lucide-react'
import '@/shared/theme.css'
import './rbac.css'
import {
  DeniedMode,
  EnforcementMode,
  evaluatePolicy,
  expandRoles,
  matchTargetBindings,
  normalizeScope,
  PolicyEffect,
  PolicySnapshot,
  PolicySubject,
  RoleGrant,
  TargetBinding,
  UserOverride,
} from '@/core/policyEngine'
import {
  RbacAuditEvent,
  RbacClientDelegate,
  rbacRuntime,
  useRbacState,
} from '@/core/rbacStore'

export const RBAC_ADMIN_MATRIX_TYPE = 'forge.rbac.admin-matrix'

export type AdminMatrixTab = 'matrix' | 'users' | 'bindings' | 'simulator' | 'audit'

export interface RbacAdminMatrixProps {
  title?: string
  defaultTab?: AdminMatrixTab
  readOnly?: boolean
  applyLocalMutations?: boolean
  scopeFilter?: string
  showHeader?: boolean
  showSimulator?: boolean
  showAuditTab?: boolean
  snapshotOverride?: PolicySnapshot
  auditEventsOverride?: RbacAuditEvent[]
}

function collectRoles(snapshot: PolicySnapshot): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  const add = (r: string) => {
    const t = (r || '').trim()
    if (!t || t === '*') return
    const key = t.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      out.push(t)
    }
  }
  for (const [parent, children] of Object.entries(snapshot.roleHierarchy || {})) {
    add(parent)
    for (const c of children || []) add(c)
  }
  for (const g of snapshot.roleGrants || []) add(g.role)
  for (const p of snapshot.permissions || []) {
    for (const ar of p.escalation?.approverRoles || []) add(ar)
  }
  return out
}

function aliasesForRole(role: string, snapshot: PolicySnapshot): string[] {
  const lower = role.toLowerCase()
  return Object.entries(snapshot.roleAliases || {})
    .filter(([, target]) => target.toLowerCase() === lower)
    .map(([alias]) => alias)
}

function collectScopes(snapshot: PolicySnapshot): string[] {
  const set = new Set<string>(['*'])
  for (const g of snapshot.roleGrants || []) {
    set.add(normalizeScope(g.scope))
  }
  for (const u of snapshot.userOverrides || []) {
    set.add(normalizeScope(u.scope))
  }
  return Array.from(set)
}

function formatTime(epochMs: number): string {
  if (!epochMs) return '—'
  try {
    return new Date(epochMs).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return String(epochMs)
  }
}

export function RbacAdminMatrixComponent(props: ComponentProps<RbacAdminMatrixProps>) {
  const {
    title = 'RBAC Policy Matrix',
    defaultTab = 'matrix',
    readOnly = false,
    applyLocalMutations = true,
    scopeFilter: initialScope = '*',
    showHeader = true,
    showSimulator = true,
    showAuditTab = true,
    snapshotOverride,
    auditEventsOverride,
  } = props.props

  const rbacState = useRbacState()
  const hasSnapshotOverride = Boolean(
    snapshotOverride &&
      Array.isArray(snapshotOverride.permissions) &&
      snapshotOverride.permissions.length > 0,
  )
  const snapshot = hasSnapshotOverride ? snapshotOverride! : rbacState.snapshot

  const [activeTab, setActiveTab] = useState<AdminMatrixTab>(defaultTab)
  const [search, setSearch] = useState('')
  const [scopeFilter, setScopeFilter] = useState(initialScope || '*')

  // User override add form state
  const [showAddUser, setShowAddUser] = useState(false)
  const [newUserEmail, setNewUserEmail] = useState('')
  const [newUserPerm, setNewUserPerm] = useState('')
  const [newUserScope, setNewUserScope] = useState('*')
  const [newUserEffect, setNewUserEffect] = useState<PolicyEffect>('deny')
  const [newUserReason, setNewUserReason] = useState('')

  // Tier-2 binding live tester state
  const [testProject, setTestProject] = useState('forge-rbac-showcase')
  const [testView, setTestView] = useState('Templates/PID_Faceplate')
  const [testCompType, setTestCompType] = useState('ia.input.numeric-entry-field')
  const [testCompName, setTestCompName] = useState('SP_Gain')

  // Simulator state
  const [simEmail, setSimEmail] = useState('operator@plant.local')
  const [simRolesInput, setSimRolesInput] = useState('')
  const [simPerm, setSimPerm] = useState('')
  const [simScope, setSimScope] = useState('Site01/Area01/Unit05')
  const [simStale, setSimStale] = useState(false)

  // Audit filter state
  const [auditKindFilter, setAuditKindFilter] = useState<string>('ALL')

  const roles = useMemo(() => collectRoles(snapshot), [snapshot])
  const scopes = useMemo(() => collectScopes(snapshot), [snapshot])
  const permissions = useMemo(() => snapshot.permissions || [], [snapshot])

  const effectiveSimPerm = simPerm || permissions[0]?.key || 'equipment.control'
  const effectiveNewUserPerm = newUserPerm || permissions[0]?.key || 'equipment.control'
  const effectiveSimRoles = useMemo(() => {
    const raw = simRolesInput.trim()
      ? simRolesInput.split(',').map((s) => s.trim()).filter(Boolean)
      : roles.length > 0
        ? [roles[roles.length - 1]]
        : []
    return raw
  }, [simRolesInput, roles])

  const mergedAuditEvents = useMemo(() => {
    const combined = [
      ...(Array.isArray(auditEventsOverride) ? auditEventsOverride : []),
      ...(rbacState.auditEvents || []),
    ]
    const byId = new Map<string, RbacAuditEvent>()
    for (const ev of combined) {
      if (ev && ev.id && !byId.has(ev.id)) {
        byId.set(ev.id, ev)
      }
    }
    return Array.from(byId.values()).sort((a, b) => (b.timestampEpochMs || 0) - (a.timestampEpochMs || 0))
  }, [auditEventsOverride, rbacState.auditEvents])

  const filteredPermissions = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return permissions
    return permissions.filter(
      (p) =>
        p.key.toLowerCase().includes(q) ||
        (p.label || '').toLowerCase().includes(q) ||
        (p.category || '').toLowerCase().includes(q),
    )
  }, [permissions, search])

  const groupedPermissions = useMemo(() => {
    const map = new Map<string, typeof permissions>()
    for (const p of filteredPermissions) {
      const cat = p.category || 'General'
      const list = map.get(cat) || []
      list.push(p)
      map.set(cat, list)
    }
    return Array.from(map.entries())
  }, [filteredPermissions])

  const fireComponentEvent = (eventName: string, payload: Record<string, unknown>) => {
    try {
      props.componentEvents?.fireComponentEvent(eventName, payload)
    } catch {
      // Ignore in standalone/unit test harness
    }
  }

  const updateLocalSnapshot = (updater: (cur: PolicySnapshot) => PolicySnapshot) => {
    if (!hasSnapshotOverride && !rbacState.connected) {
      rbacRuntime.setLocalState({ snapshot: updater(rbacRuntime.getState().snapshot) })
    }
  }

  const findDirectGrant = (role: string, permKey: string, scope: string): RoleGrant | undefined => {
    const norm = normalizeScope(scope)
    return (snapshot.roleGrants || []).find(
      (g) =>
        g.role.toLowerCase() === role.toLowerCase() &&
        g.permission.toLowerCase() === permKey.toLowerCase() &&
        normalizeScope(g.scope).toLowerCase() === norm.toLowerCase(),
    )
  }

  const handleCycleCell = (role: string, permKey: string) => {
    if (readOnly) return
    const normScope = normalizeScope(scopeFilter)
    const existing = findDirectGrant(role, permKey, normScope)

    // Cycle: none -> allow -> deny -> remove
    if (!existing) {
      if (applyLocalMutations) {
        rbacRuntime.adminMutate({
          action: 'setRoleGrant',
          role,
          permission: permKey,
          scope: normScope,
          effect: 'allow',
        })
        updateLocalSnapshot((cur) => ({
          ...cur,
          roleGrants: [
            ...cur.roleGrants,
            {
              id: `rg-local-${Date.now()}`,
              role,
              permission: permKey,
              scope: normScope,
              effect: 'allow',
              source: 'live-override',
            },
          ],
        }))
      }
      fireComponentEvent('onRoleGrantChange', {
        action: 'set',
        role,
        permission: permKey,
        scope: normScope,
        effect: 'allow',
      })
    } else if (existing.effect === 'allow') {
      if (applyLocalMutations) {
        rbacRuntime.adminMutate({
          action: 'setRoleGrant',
          role,
          permission: permKey,
          scope: normScope,
          effect: 'deny',
        })
        updateLocalSnapshot((cur) => ({
          ...cur,
          roleGrants: cur.roleGrants.map((g) => (g.id === existing.id ? { ...g, effect: 'deny' } : g)),
        }))
      }
      fireComponentEvent('onRoleGrantChange', {
        action: 'set',
        role,
        permission: permKey,
        scope: normScope,
        effect: 'deny',
        previousGrantId: existing.id,
      })
    } else {
      if (applyLocalMutations) {
        rbacRuntime.adminMutate({
          action: 'removeRoleGrant',
          role,
          permission: permKey,
          scope: normScope,
        })
        updateLocalSnapshot((cur) => ({
          ...cur,
          roleGrants: cur.roleGrants.filter((g) => g.id !== existing.id),
        }))
      }
      fireComponentEvent('onRoleGrantChange', {
        action: 'delete',
        role,
        permission: permKey,
        scope: normScope,
        previousGrantId: existing.id,
      })
    }
  }

  const handleSaveUserOverride = (e: React.FormEvent) => {
    e.preventDefault()
    if (readOnly || !newUserEmail.trim()) return
    const payload: UserOverride = {
      id: `uo-${Date.now()}`,
      userEmail: newUserEmail.trim(),
      userName: newUserEmail.trim().split('@')[0],
      permission: effectiveNewUserPerm,
      scope: normalizeScope(newUserScope),
      effect: newUserEffect,
      reason: newUserReason.trim(),
    }
    if (applyLocalMutations) {
      rbacRuntime.adminMutate({
        action: 'setUserOverride',
        userEmail: payload.userEmail,
        userName: payload.userName,
        permission: payload.permission,
        scope: payload.scope,
        effect: payload.effect,
        reason: payload.reason,
      })
      updateLocalSnapshot((cur) => ({
        ...cur,
        userOverrides: [...cur.userOverrides, payload],
      }))
    }
    fireComponentEvent('onUserOverrideSave', payload as unknown as Record<string, unknown>)
    setNewUserEmail('')
    setNewUserReason('')
    setShowAddUser(false)
  }

  const handleDeleteUserOverride = (id: string) => {
    if (readOnly) return
    if (applyLocalMutations) {
      rbacRuntime.adminMutate({ action: 'removeUserOverride', id })
      updateLocalSnapshot((cur) => ({
        ...cur,
        userOverrides: cur.userOverrides.filter((u) => u.id !== id),
      }))
    }
    fireComponentEvent('onUserOverrideDelete', { id })
  }

  const handleToggleBindingEnforcement = (binding: TargetBinding) => {
    if (readOnly) return
    const nextMode: EnforcementMode = binding.enforcement === 'audit' ? 'enforce' : 'audit'
    const updated: TargetBinding = { ...binding, enforcement: nextMode }
    if (applyLocalMutations) {
      rbacRuntime.adminMutate({ action: 'saveTargetBinding', binding: updated })
      updateLocalSnapshot((cur) => ({
        ...cur,
        targetBindings: cur.targetBindings.map((b) => (b.id === binding.id ? updated : b)),
      }))
    }
    fireComponentEvent('onTargetBindingSave', updated as unknown as Record<string, unknown>)
  }

  const handleToggleBindingEnabled = (binding: TargetBinding) => {
    if (readOnly) return
    const updated: TargetBinding = { ...binding, enabled: !binding.enabled }
    if (applyLocalMutations) {
      rbacRuntime.adminMutate({ action: 'saveTargetBinding', binding: updated })
      updateLocalSnapshot((cur) => ({
        ...cur,
        targetBindings: cur.targetBindings.map((b) => (b.id === binding.id ? updated : b)),
      }))
    }
    fireComponentEvent('onTargetBindingSave', updated as unknown as Record<string, unknown>)
  }

  const handleRefresh = () => {
    rbacRuntime.adminMutate({ action: 'reload' })
    fireComponentEvent('onRefreshRequested', { currentVersion: snapshot.version })
  }

  // Simulator live computation
  const simSubject: PolicySubject = useMemo(
    () => ({
      email: simEmail.trim(),
      userName: simEmail.trim().split('@')[0],
      roles: effectiveSimRoles,
      authenticated: true,
    }),
    [simEmail, effectiveSimRoles],
  )
  const simExpandedRoles = useMemo(
    () => Array.from(expandRoles(simSubject, snapshot)),
    [simSubject, snapshot],
  )
  const simDecision = useMemo(
    () => evaluatePolicy(simSubject, effectiveSimPerm, simScope, snapshot, [], Date.now(), simStale),
    [simSubject, effectiveSimPerm, simScope, snapshot, simStale],
  )

  const tier2Matches = useMemo(
    () => matchTargetBindings(testProject, testView, testCompType, testCompName, [], snapshot),
    [testProject, testView, testCompType, testCompName, snapshot],
  )
  const tier2MatchIds = useMemo(() => new Set(tier2Matches.map((b) => b.id)), [tier2Matches])

  const auditBindingsCount = (snapshot.targetBindings || []).filter(
    (b) => b.enabled && b.enforcement === 'audit',
  ).length
  const enforceBindingsCount = (snapshot.targetBindings || []).filter(
    (b) => b.enabled && b.enforcement === 'enforce',
  ).length

  const filteredAudit = useMemo(() => {
    if (auditKindFilter === 'ALL') return mergedAuditEvents
    return mergedAuditEvents.filter((ev) => ev.kind === auditKindFilter)
  }, [mergedAuditEvents, auditKindFilter])

  return (
    <div {...props.emit()} className="forge-rbac-admin" data-testid="forge-rbac-admin-matrix">
      {showHeader && (
        <div className="forge-rbac-admin-header">
          <div className="forge-rbac-admin-title-row">
            <div className="forge-rbac-admin-title-group">
              <Shield size={18} className="forge-rbac-admin-accent" />
              <h2 className="forge-rbac-admin-title">{title}</h2>
              <span
                className={`forge-rbac-pill ${rbacState.stale ? 'forge-rbac-pill--warn' : 'forge-rbac-pill--ok'}`}
                data-testid="forge-rbac-policy-version"
              >
                {rbacState.stale ? 'STALE' : 'LIVE'} · {snapshot.version || 'uninitialized'}
              </span>
            </div>
            <button
              type="button"
              className="forge-rbac-btn forge-rbac-btn--ghost"
              onClick={handleRefresh}
              data-testid="forge-rbac-refresh-btn"
            >
              <RefreshCw size={13} />
              <span>Sync Policy</span>
            </button>
          </div>

          <div className="forge-rbac-kpi-grid">
            <div className="forge-rbac-kpi">
              <span className="forge-rbac-kpi-label">Permissions</span>
              <span className="forge-rbac-kpi-val">{permissions.length}</span>
            </div>
            <div className="forge-rbac-kpi">
              <span className="forge-rbac-kpi-label">Canonical Roles</span>
              <span className="forge-rbac-kpi-val">{roles.length}</span>
            </div>
            <div className="forge-rbac-kpi">
              <span className="forge-rbac-kpi-label">User Overrides</span>
              <span className="forge-rbac-kpi-val">{(snapshot.userOverrides || []).length}</span>
            </div>
            <div className="forge-rbac-kpi">
              <span className="forge-rbac-kpi-label">Tier-2 Auto-Wrap</span>
              <span className="forge-rbac-kpi-val">
                {auditBindingsCount} Audit / {enforceBindingsCount} Enforce
              </span>
            </div>
            <div className="forge-rbac-kpi">
              <span className="forge-rbac-kpi-label">Audit Events</span>
              <span className="forge-rbac-kpi-val">{mergedAuditEvents.length}</span>
            </div>
          </div>
        </div>
      )}

      <div className="forge-rbac-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'matrix'}
          className={`forge-rbac-tab ${activeTab === 'matrix' ? 'is-active' : ''}`}
          onClick={() => setActiveTab('matrix')}
          data-testid="forge-rbac-tab-matrix"
        >
          <Sliders size={14} />
          <span>Role Matrix</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'users'}
          className={`forge-rbac-tab ${activeTab === 'users' ? 'is-active' : ''}`}
          onClick={() => setActiveTab('users')}
          data-testid="forge-rbac-tab-users"
        >
          <UserCog size={14} />
          <span>User Overrides ({(snapshot.userOverrides || []).length})</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'bindings'}
          className={`forge-rbac-tab ${activeTab === 'bindings' ? 'is-active' : ''}`}
          onClick={() => setActiveTab('bindings')}
          data-testid="forge-rbac-tab-bindings"
        >
          <Layers size={14} />
          <span>Tier-2 Rules ({(snapshot.targetBindings || []).length})</span>
        </button>
        {showSimulator && (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'simulator'}
            className={`forge-rbac-tab ${activeTab === 'simulator' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('simulator')}
            data-testid="forge-rbac-tab-simulator"
          >
            <FlaskConical size={14} />
            <span>Access Simulator</span>
          </button>
        )}
        {showAuditTab && (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'audit'}
            className={`forge-rbac-tab ${activeTab === 'audit' ? 'is-active' : ''}`}
            onClick={() => setActiveTab('audit')}
            data-testid="forge-rbac-tab-audit"
          >
            <Activity size={14} />
            <span>Audit Feed ({mergedAuditEvents.length})</span>
          </button>
        )}
      </div>

      {/* TAB 1: ROLE x PERMISSION MATRIX */}
      {activeTab === 'matrix' && (
        <div className="forge-rbac-panel" data-testid="forge-rbac-panel-matrix">
          <div className="forge-rbac-toolbar">
            <div className="forge-rbac-search">
              <Search size={14} />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter permissions or category..."
              />
            </div>
            <label className="forge-rbac-scope-select">
              <span>Asset Scope:</span>
              <select value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)}>
                {scopes.map((sc) => (
                  <option key={sc} value={sc}>
                    {sc}
                  </option>
                ))}
              </select>
            </label>
            {!readOnly && (
              <span className="forge-rbac-hint">Click any cell to cycle Allow → Deny → Clear</span>
            )}
          </div>

          <div className="forge-rbac-table-wrap">
            <table className="forge-rbac-matrix-table">
              <thead>
                <tr>
                  <th className="forge-rbac-sticky-col">Permission</th>
                  {roles.map((role) => {
                    const aliases = aliasesForRole(role, snapshot)
                    return (
                      <th key={role} title={aliases.length ? `Aliases: ${aliases.join(', ')}` : role}>
                        <div className="forge-rbac-role-col">
                          <span>{role}</span>
                          {aliases.length > 0 && (
                            <span className="forge-rbac-alias-tag">+{aliases.length} alias</span>
                          )}
                        </div>
                      </th>
                    )
                  })}
                </tr>
              </thead>
              <tbody>
                {groupedPermissions.map(([cat, perms]) => (
                  <React.Fragment key={cat}>
                    <tr className="forge-rbac-cat-row">
                      <td colSpan={roles.length + 1}>{cat}</td>
                    </tr>
                    {perms.map((perm) => (
                      <tr key={perm.key}>
                        <td className="forge-rbac-sticky-col">
                          <div className="forge-rbac-perm-cell">
                            <span className="forge-rbac-perm-key">{perm.key}</span>
                            {perm.label && <span className="forge-rbac-perm-label">{perm.label}</span>}
                            <div className="forge-rbac-perm-badges">
                              {perm.defaultOnStale === 'fail-closed' && (
                                <span className="forge-rbac-mini-badge forge-rbac-mini-badge--warn">
                                  fail-closed
                                </span>
                              )}
                              {perm.escalation?.allowed && (
                                <span className="forge-rbac-mini-badge forge-rbac-mini-badge--info">
                                  <KeyRound size={10} /> escalate
                                </span>
                              )}
                            </div>
                          </div>
                        </td>
                        {roles.map((role) => {
                          const direct = findDirectGrant(role, perm.key, scopeFilter)
                          const effective = evaluatePolicy(
                            { authenticated: true, roles: [role] },
                            perm.key,
                            scopeFilter,
                            snapshot,
                          )
                          const stateClass =
                            direct?.effect === 'deny'
                              ? 'is-deny'
                              : direct?.effect === 'allow'
                                ? 'is-allow'
                                : effective.allowed
                                  ? 'is-inherited'
                                  : 'is-none'
                          return (
                            <td key={role} className="forge-rbac-matrix-cell-td">
                              <button
                                type="button"
                                disabled={readOnly}
                                className={`forge-rbac-cell-btn ${stateClass}`}
                                onClick={() => handleCycleCell(role, perm.key)}
                                title={`${role} × ${perm.key} @ ${scopeFilter}: ${effective.reason}`}
                                data-testid={`matrix-cell-${role}-${perm.key}`}
                              >
                                {direct?.effect === 'allow' && (
                                  <>
                                    <Check size={13} />
                                    <span>Allow</span>
                                  </>
                                )}
                                {direct?.effect === 'deny' && (
                                  <>
                                    <X size={13} />
                                    <span>Deny</span>
                                  </>
                                )}
                                {!direct && effective.allowed && <span>Inherited</span>}
                                {!direct && !effective.allowed && <span>—</span>}
                              </button>
                            </td>
                          )
                        })}
                      </tr>
                    ))}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: PER-USER OVERRIDES */}
      {activeTab === 'users' && (
        <div className="forge-rbac-panel" data-testid="forge-rbac-panel-users">
          <div className="forge-rbac-toolbar">
            <span className="forge-rbac-hint">
              Per-user overrides outrank all role grants (User Deny &gt; User Allow &gt; Role Deny &gt; Role Allow).
            </span>
            {!readOnly && (
              <button
                type="button"
                className="forge-rbac-btn forge-rbac-btn--primary"
                onClick={() => setShowAddUser((v) => !v)}
                data-testid="forge-rbac-add-user-btn"
              >
                <Plus size={14} />
                <span>Add User Override</span>
              </button>
            )}
          </div>

          {showAddUser && !readOnly && (
            <form className="forge-rbac-inline-form" onSubmit={handleSaveUserOverride}>
              <input
                type="email"
                required
                placeholder="user@company.com"
                value={newUserEmail}
                onChange={(e) => setNewUserEmail(e.target.value)}
                data-testid="forge-rbac-new-user-email"
              />
              <select
                value={effectiveNewUserPerm}
                onChange={(e) => setNewUserPerm(e.target.value)}
                data-testid="forge-rbac-new-user-perm"
              >
                {permissions.map((p) => (
                  <option key={p.key} value={p.key}>
                    {p.key}
                  </option>
                ))}
              </select>
              <input
                type="text"
                placeholder="Asset scope (e.g. Site01/*)"
                value={newUserScope}
                onChange={(e) => setNewUserScope(e.target.value)}
              />
              <select
                value={newUserEffect}
                onChange={(e) => setNewUserEffect(e.target.value as PolicyEffect)}
              >
                <option value="deny">Deny</option>
                <option value="allow">Allow</option>
              </select>
              <input
                type="text"
                placeholder="Reason / ticket ref"
                value={newUserReason}
                onChange={(e) => setNewUserReason(e.target.value)}
              />
              <button
                type="submit"
                className="forge-rbac-btn forge-rbac-btn--primary"
                data-testid="forge-rbac-save-user-btn"
              >
                Save
              </button>
            </form>
          )}

          <div className="forge-rbac-table-wrap">
            <table className="forge-rbac-data-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Permission</th>
                  <th>Asset Scope</th>
                  <th>Effect</th>
                  <th>Reason</th>
                  {!readOnly && <th></th>}
                </tr>
              </thead>
              <tbody>
                {(snapshot.userOverrides || []).length === 0 ? (
                  <tr>
                    <td colSpan={readOnly ? 5 : 6} className="forge-rbac-empty">
                      No per-user overrides configured.
                    </td>
                  </tr>
                ) : (
                  (snapshot.userOverrides || []).map((ov) => (
                    <tr key={ov.id}>
                      <td>{ov.userEmail || ov.userName}</td>
                      <td>
                        <code>{ov.permission}</code>
                      </td>
                      <td>
                        <code>{ov.scope}</code>
                      </td>
                      <td>
                        <span
                          className={`forge-rbac-pill ${ov.effect === 'allow' ? 'forge-rbac-pill--ok' : 'forge-rbac-pill--danger'}`}
                        >
                          {ov.effect.toUpperCase()}
                        </span>
                      </td>
                      <td>{ov.reason || '—'}</td>
                      {!readOnly && (
                        <td>
                          <button
                            type="button"
                            className="forge-rbac-icon-btn"
                            onClick={() => handleDeleteUserOverride(ov.id)}
                            title="Delete override"
                          >
                            <Trash2 size={14} />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: TIER-2 AUTO-WRAP TARGET BINDINGS */}
      {activeTab === 'bindings' && (
        <div className="forge-rbac-panel" data-testid="forge-rbac-panel-bindings">
          <div className="forge-rbac-tester-box">
            <div className="forge-rbac-tester-title">
              <Eye size={14} />
              <span>Tier-2 View / Component Matcher Preview</span>
              <span className="forge-rbac-pill forge-rbac-pill--info">
                {tier2Matches.length} rule(s) matched
              </span>
            </div>
            <div className="forge-rbac-tester-grid">
              <input
                type="text"
                value={testProject}
                onChange={(e) => setTestProject(e.target.value)}
                placeholder="Project"
              />
              <input
                type="text"
                value={testView}
                onChange={(e) => setTestView(e.target.value)}
                placeholder="View path (e.g. Area01/UnitPopup)"
              />
              <input
                type="text"
                value={testCompType}
                onChange={(e) => setTestCompType(e.target.value)}
                placeholder="Component type (e.g. ia.input.button)"
              />
              <input
                type="text"
                value={testCompName}
                onChange={(e) => setTestCompName(e.target.value)}
                placeholder="Component meta.name"
              />
            </div>
          </div>

          <div className="forge-rbac-table-wrap">
            <table className="forge-rbac-data-table">
              <thead>
                <tr>
                  <th>Rule / Priority</th>
                  <th>Enforcement</th>
                  <th>Project &amp; View Glob</th>
                  <th>Targets &amp; Exclusions</th>
                  <th>Permission &amp; Mode</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {(snapshot.targetBindings || []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="forge-rbac-empty">
                      No Tier-2 target bindings configured.
                    </td>
                  </tr>
                ) : (
                  (snapshot.targetBindings || []).map((b) => {
                    const isMatched = tier2MatchIds.has(b.id)
                    return (
                      <tr key={b.id} className={isMatched ? 'forge-rbac-row-matched' : ''}>
                        <td>
                          <div className="forge-rbac-perm-cell">
                            <span className="forge-rbac-perm-key">{b.id}</span>
                            <span className="forge-rbac-perm-label">
                              Tier {b.tier} · Priority {b.priority}
                              {isMatched ? ' · MATCH' : ''}
                            </span>
                          </div>
                        </td>
                        <td>
                          <button
                            type="button"
                            disabled={readOnly}
                            className={`forge-rbac-pill forge-rbac-pill-btn ${
                              b.enforcement === 'enforce'
                                ? 'forge-rbac-pill--danger'
                                : 'forge-rbac-pill--warn'
                            }`}
                            onClick={() => handleToggleBindingEnforcement(b)}
                            data-testid={`binding-mode-${b.id}`}
                          >
                            {b.enforcement === 'enforce' ? 'ENFORCE' : 'AUDIT (DRY-RUN)'}
                          </button>
                        </td>
                        <td>
                          <div>
                            <code>{b.match.project || '*'}</code>
                          </div>
                          <div>
                            <code>{b.match.viewPattern || '*'}</code>
                          </div>
                        </td>
                        <td>
                          <div>{(b.match.componentTypes || ['*']).join(', ')}</div>
                          {b.match.excludeNames && b.match.excludeNames.length > 0 && (
                            <span className="forge-rbac-perm-label">
                              Excl: {b.match.excludeNames.join(', ')}
                            </span>
                          )}
                        </td>
                        <td>
                          <div>
                            <code>{b.permission}</code>
                          </div>
                          <span className="forge-rbac-perm-label">
                            onDenied: {b.onDenied}
                            {b.scopeExpr ? ` · ${b.scopeExpr}` : ''}
                          </span>
                        </td>
                        <td>
                          <button
                            type="button"
                            disabled={readOnly}
                            className={`forge-rbac-btn forge-rbac-btn--xs ${
                              b.enabled ? 'forge-rbac-btn--ghost' : 'forge-rbac-btn--muted'
                            }`}
                            onClick={() => handleToggleBindingEnabled(b)}
                          >
                            {b.enabled ? 'Enabled' : 'Disabled'}
                          </button>
                        </td>
                      </tr>
                    )
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: LIVE ACCESS SIMULATOR ("EXPLAIN WHY") */}
      {activeTab === 'simulator' && showSimulator && (
        <div className="forge-rbac-panel" data-testid="forge-rbac-panel-simulator">
          <div className="forge-rbac-sim-grid">
            <div className="forge-rbac-sim-form">
              <label className="forge-rbac-field">
                <span>User Email / Username</span>
                <input
                  type="text"
                  value={simEmail}
                  onChange={(e) => setSimEmail(e.target.value)}
                  data-testid="forge-rbac-sim-email"
                />
              </label>
              <label className="forge-rbac-field">
                <span>Roles / Legacy Aliases (comma-separated)</span>
                <input
                  type="text"
                  value={simRolesInput}
                  onChange={(e) => setSimRolesInput(e.target.value)}
                  placeholder={roles.join(', ')}
                  data-testid="forge-rbac-sim-roles"
                />
              </label>
              <div className="forge-rbac-role-chips">
                {roles.map((r) => (
                  <button
                    key={r}
                    type="button"
                    className={`forge-rbac-chip ${effectiveSimRoles.includes(r) ? 'is-selected' : ''}`}
                    onClick={() => setSimRolesInput(r)}
                  >
                    {r}
                  </button>
                ))}
              </div>
              <label className="forge-rbac-field">
                <span>Permission</span>
                <select
                  value={effectiveSimPerm}
                  onChange={(e) => setSimPerm(e.target.value)}
                  data-testid="forge-rbac-sim-perm"
                >
                  {permissions.map((p) => (
                    <option key={p.key} value={p.key}>
                      {p.key} {p.label ? `— ${p.label}` : ''}
                    </option>
                  ))}
                </select>
              </label>
              <label className="forge-rbac-field">
                <span>ISA-95 Asset Scope (supports [Provider] prefix)</span>
                <input
                  type="text"
                  value={simScope}
                  onChange={(e) => setSimScope(e.target.value)}
                  data-testid="forge-rbac-sim-scope"
                />
              </label>
              <label className="forge-rbac-checkbox">
                <input
                  type="checkbox"
                  checked={simStale}
                  onChange={(e) => setSimStale(e.target.checked)}
                />
                <span>Simulate Offline / Stale Policy Cache</span>
              </label>
            </div>

            <div className="forge-rbac-sim-result">
              <div
                className={`forge-rbac-verdict ${simDecision.allowed ? 'is-allow' : 'is-deny'}`}
                data-testid="forge-rbac-sim-verdict"
              >
                {simDecision.allowed ? <ShieldCheck size={22} /> : <ShieldAlert size={22} />}
                <div>
                  <div className="forge-rbac-verdict-title">
                    {simDecision.allowed ? 'ALLOWED' : `DENIED (${simDecision.onDenied.toUpperCase()})`}
                  </div>
                  <div className="forge-rbac-verdict-reason">{simDecision.reason}</div>
                </div>
              </div>

              <div className="forge-rbac-sim-meta">
                <div>
                  <strong>Normalized Scope:</strong> <code>{simDecision.scope}</code>
                </div>
                <div>
                  <strong>Effective Roles (alias + hierarchy):</strong>{' '}
                  {simExpandedRoles.length > 0 ? simExpandedRoles.join(', ') : 'none'}
                </div>
                {!simDecision.allowed && simDecision.canEscalate && (
                  <div>
                    <strong>Escalation Approvers:</strong>{' '}
                    {simDecision.approverRoles.join(', ') || 'any authorized approver'}
                  </div>
                )}
              </div>

              <div className="forge-rbac-trace">
                <div className="forge-rbac-trace-heading">Precedence Evaluation Trace</div>
                {(simDecision.trace || []).map((step, idx) => (
                  <div
                    key={`${step.layer}-${idx}`}
                    className={`forge-rbac-trace-step ${
                      step.matched
                        ? step.effect === 'allow'
                          ? 'is-allow'
                          : 'is-deny'
                        : 'is-skip'
                    }`}
                  >
                    <span className="forge-rbac-trace-layer">{step.layer}</span>
                    <span className="forge-rbac-trace-detail">{step.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: ESCALATION & AUDIT FEED */}
      {activeTab === 'audit' && showAuditTab && (
        <div className="forge-rbac-panel" data-testid="forge-rbac-panel-audit">
          <div className="forge-rbac-toolbar">
            <select
              value={auditKindFilter}
              onChange={(e) => setAuditKindFilter(e.target.value)}
              data-testid="forge-rbac-audit-filter"
            >
              <option value="ALL">All Events</option>
              <option value="ESCALATION_GRANTED">Escalation Granted</option>
              <option value="ESCALATION_DENIED">Escalation Denied</option>
              <option value="TIER2_AUDIT_HIT">Tier-2 Audit Hits</option>
              <option value="POLICY_MUTATION">Policy Mutations</option>
              <option value="REQUIRE_DENIED">Require Denied</option>
            </select>
            <span className="forge-rbac-hint">
              Showing {filteredAudit.length} recent event(s) from Gateway &amp; MES
            </span>
          </div>

          <div className="forge-rbac-table-wrap">
            <table className="forge-rbac-data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Kind</th>
                  <th>Actor / Approver</th>
                  <th>Permission &amp; Scope</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {filteredAudit.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="forge-rbac-empty">
                      No RBAC audit events recorded yet.
                    </td>
                  </tr>
                ) : (
                  filteredAudit.map((ev) => (
                    <tr key={ev.id}>
                      <td>{formatTime(ev.timestampEpochMs)}</td>
                      <td>
                        <span
                          className={`forge-rbac-pill ${
                            ev.allowed ? 'forge-rbac-pill--ok' : 'forge-rbac-pill--warn'
                          }`}
                        >
                          {ev.kind}
                        </span>
                      </td>
                      <td>
                        {ev.requester}
                        {ev.approver ? ` → ${ev.approver}` : ''}
                      </td>
                      <td>
                        <code>{ev.permission || '—'}</code>{' '}
                        {ev.scope ? <span className="forge-rbac-perm-label">@ {ev.scope}</span> : null}
                      </td>
                      <td>{ev.detail || ev.reason || '—'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

export class RbacAdminMatrixMeta implements ComponentMeta {
  getComponentType(): string {
    return RBAC_ADMIN_MATRIX_TYPE
  }

  getViewComponent(): PComponent {
    return RbacAdminMatrixComponent as unknown as PComponent
  }

  getDefaultSize(): { width: number; height: number } {
    return { width: 960, height: 640 }
  }

  createDelegate(component: AbstractUIElementStore): ComponentStoreDelegate | undefined {
    return new RbacClientDelegate(component)
  }

  getPropsReducer(tree: PropertyTree): RbacAdminMatrixProps {
    return {
      title: tree.readString('title', 'RBAC Policy Matrix'),
      defaultTab: tree.readString('defaultTab', 'matrix') as AdminMatrixTab,
      readOnly: tree.readBoolean('readOnly', false),
      applyLocalMutations: tree.readBoolean('applyLocalMutations', true),
      scopeFilter: tree.readString('scopeFilter', '*'),
      showHeader: tree.readBoolean('showHeader', true),
      showSimulator: tree.readBoolean('showSimulator', true),
      showAuditTab: tree.readBoolean('showAuditTab', true),
      snapshotOverride: tree.read('snapshotOverride', {}) as PolicySnapshot,
      auditEventsOverride: tree.readArray('auditEventsOverride', []) as RbacAuditEvent[],
    }
  }
}
