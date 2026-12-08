export type PolicyEffect = 'allow' | 'deny'
export type DeniedMode = 'hide' | 'disable' | 'readonly' | 'escalate'
export type EnforcementMode = 'audit' | 'enforce'

export interface EscalationPolicy {
  allowed: boolean
  approverRoles: string[]
  requireReason: boolean
  allowSelfEscalation: boolean
  maxZoneTtlSec: number
}

export interface PermissionSpec {
  key: string
  category?: string
  label?: string
  defaultOnStale?: 'allow-cached' | 'fail-closed'
  defaultOnDenied?: DeniedMode
  escalation?: EscalationPolicy
}

export interface RoleGrant {
  id: string
  role: string
  permission: string
  scope: string
  effect: PolicyEffect
  onDenied?: DeniedMode | null
  source?: string
}

export interface UserOverride {
  id: string
  userEmail?: string
  userName?: string
  permission: string
  scope: string
  effect: PolicyEffect
  onDenied?: DeniedMode | null
  reason?: string
}

export interface TargetMatch {
  project?: string
  viewPattern?: string
  componentTypes?: string[]
  namePattern?: string | null
  excludeNames?: string[]
  styleClass?: string | null
}

export interface TargetBinding {
  id: string
  tier: number
  enabled: boolean
  enforcement: EnforcementMode
  match: TargetMatch
  scopeExpr?: string | null
  permission: string
  onDenied: DeniedMode
  priority: number
}

export interface PolicySnapshot {
  schemaVersion: string
  version: string
  generatedAt?: string
  roleHierarchy: Record<string, string[]>
  roleAliases: Record<string, string>
  permissions: PermissionSpec[]
  roleGrants: RoleGrant[]
  userOverrides: UserOverride[]
  targetBindings: TargetBinding[]
}

export interface PolicySubject {
  userName?: string
  email?: string
  roles?: string[]
  securityLevels?: string[]
  sessionId?: string
  authenticated?: boolean
}

export interface OverrideToken {
  tokenId: string
  sessionId: string
  requester: string
  approver: string
  permission: string
  scope: string
  reason: string
  singleUse: boolean
  expiresAtEpochMs: number
  consumed?: boolean
}

export interface TraceStep {
  layer: string
  matched: boolean
  effect: 'allow' | 'deny' | 'skip'
  detail: string
}

export interface PolicyDecision {
  allowed: boolean
  permission: string
  scope: string
  onDenied: DeniedMode
  canEscalate: boolean
  approverRoles: string[]
  requireReason: boolean
  maxZoneTtlSec: number
  reason: string
  matchedRuleId?: string
  source: string
  overrideBy?: string
  overrideTokenId?: string
  overrideExpiresAtMs?: number
  trace?: TraceStep[]
}

export function normalizeScope(raw?: string | null): string {
  if (!raw || !raw.trim()) return '*'
  const stripped = raw
    .trim()
    .replace(/^\[[^\]]+\]/, '')
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '')
    .replace(/\/+/g, '/')
  return stripped || '*'
}

export function joinDomainPermission(
  domain: string | undefined,
  perm: string | undefined,
  snapshot?: PolicySnapshot,
): string {
  const p = (perm || '').trim()
  const d = (domain || '').trim()
  if (!p) return d
  if (!d) return p
  if (p.toLowerCase().startsWith(`${d.toLowerCase()}.`)) return p
  if (snapshot?.permissions?.some((spec) => spec.key.toLowerCase() === p.toLowerCase())) {
    return p
  }
  return `${d}.${p}`
}

export function scopeMatches(patternRaw?: string | null, targetRaw?: string | null): number {
  const pattern = normalizeScope(patternRaw)
  const target = normalizeScope(targetRaw)
  if (pattern === '*' || pattern === '**') return 0
  if (target === '*' || target === '**') return pattern === '*' ? 0 : -1

  const p = pattern.toLowerCase()
  const t = target.toLowerCase()
  if (p === t) return 1000 + (p.match(/\//g)?.length ?? 0)

  const prefixWild = p.endsWith('/**')
    ? p.slice(0, -3)
    : p.endsWith('/*')
      ? p.slice(0, -2)
      : null
  if (prefixWild !== null) {
    if (!prefixWild) return 0
    if (t === prefixWild || t.startsWith(`${prefixWild}/`)) {
      return 100 + (prefixWild.match(/\//g)?.length ?? 0) + 1
    }
  }
  return -1
}

export function permissionMatches(patternRaw?: string | null, requestedRaw?: string | null): number {
  const p = (patternRaw || '').trim().toLowerCase()
  const r = (requestedRaw || '').trim().toLowerCase()
  if (!p || !r) return -1
  if (p === '*') return 0
  if (p === r) return 1000
  if (p.endsWith('.*')) {
    const base = p.slice(0, -2)
    if (r === base || r.startsWith(`${base}.`)) {
      return 100 + (base.match(/\./g)?.length ?? 0) + 1
    }
  }
  return -1
}

export function expandRoles(subject: PolicySubject, snapshot: PolicySnapshot): Set<string> {
  const aliasesLower: Record<string, string> = {}
  for (const [k, v] of Object.entries(snapshot.roleAliases || {})) {
    aliasesLower[k.trim().toLowerCase()] = v.trim()
  }
  const hierLower: Record<string, string[]> = {}
  for (const [k, v] of Object.entries(snapshot.roleHierarchy || {})) {
    hierLower[k.trim().toLowerCase()] = v || []
  }

  const seed: string[] = []
  for (const r of subject.roles || []) {
    if (r && r.trim()) seed.push(r.trim())
  }
  for (const lvl of subject.securityLevels || []) {
    const parts = (lvl || '').trim().split('/')
    const idx = parts.findIndex((p) => p.toLowerCase() === 'roles')
    if (idx >= 0 && idx + 1 < parts.length && parts[idx + 1].trim()) {
      seed.push(parts[idx + 1].trim())
    }
  }

  const effective = new Set<string>()
  const queue: string[] = []
  const enqueue = (role: string) => {
    const t = role.trim()
    if (!t) return
    const canonical = aliasesLower[t.toLowerCase()] || t
    if (!effective.has(canonical)) {
      effective.add(canonical)
      queue.push(canonical)
    }
    if (canonical !== t && !effective.has(t)) {
      effective.add(t)
      queue.push(t)
    }
  }
  seed.forEach(enqueue)
  while (queue.length > 0) {
    const cur = queue.shift()!
    const children = hierLower[cur.toLowerCase()] || []
    children.forEach(enqueue)
  }
  return effective
}

export function evaluatePolicy(
  subject: PolicySubject,
  permission: string,
  rawScope: string | undefined,
  snapshot: PolicySnapshot,
  activeTokens: OverrideToken[] = [],
  nowMs: number = Date.now(),
  isStale = false,
): PolicyDecision {
  const scope = normalizeScope(rawScope)
  const permSpec = (snapshot.permissions || []).find(
    (p) => p.key.toLowerCase() === permission.toLowerCase(),
  )
  const esc: EscalationPolicy = permSpec?.escalation || {
    allowed: false,
    approverRoles: [],
    requireReason: true,
    allowSelfEscalation: false,
    maxZoneTtlSec: 300,
  }
  const defaultDenied: DeniedMode =
    permSpec?.defaultOnDenied || (esc.allowed ? 'escalate' : 'disable')
  const trace: TraceStep[] = []

  if (isStale && permSpec?.defaultOnStale === 'fail-closed') {
    trace.push({
      layer: 'stale-guard',
      matched: true,
      effect: 'deny',
      detail: `Policy cache is stale and '${permission}' is fail-closed`,
    })
    return {
      allowed: false,
      permission,
      scope,
      onDenied: 'disable',
      canEscalate: false,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: `Policy cache stale — '${permission}' requires live verification`,
      source: 'stale-fail-closed',
      trace,
    }
  }
  trace.push({
    layer: 'stale-guard',
    matched: false,
    effect: 'skip',
    detail: isStale ? 'Cache stale, permission allows cached fallback' : 'Policy cache is fresh',
  })

  const tok = activeTokens.find(
    (t) =>
      !t.consumed &&
      (t.expiresAtEpochMs <= 0 || nowMs < t.expiresAtEpochMs) &&
      (!t.sessionId || !subject.sessionId || t.sessionId === subject.sessionId) &&
      permissionMatches(t.permission, permission) >= 0 &&
      scopeMatches(t.scope, scope) >= 0,
  )
  if (tok) {
    trace.push({
      layer: 'escalation-token',
      matched: true,
      effect: 'allow',
      detail: `Active override ${tok.tokenId} approved by ${tok.approver}`,
    })
    return {
      allowed: true,
      permission,
      scope,
      onDenied: defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: `Approved via supervisor override (${tok.approver})`,
      matchedRuleId: tok.tokenId,
      source: 'escalation',
      overrideBy: tok.approver,
      overrideTokenId: tok.tokenId,
      overrideExpiresAtMs: tok.expiresAtEpochMs > 0 ? tok.expiresAtEpochMs : undefined,
      trace,
    }
  }
  trace.push({
    layer: 'escalation-token',
    matched: false,
    effect: 'skip',
    detail: 'No active override token for this permission/scope',
  })

  const hasIdentity = Boolean(
    subject.authenticated ||
      (subject.roles && subject.roles.length > 0) ||
      subject.email ||
      subject.userName,
  )
  if (!hasIdentity) {
    trace.push({
      layer: 'auth-check',
      matched: true,
      effect: 'deny',
      detail: 'Session is unauthenticated',
    })
    return {
      allowed: false,
      permission,
      scope,
      onDenied: defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: `Sign in required for '${permission}' on ${scope}`,
      source: 'unauthenticated',
      trace,
    }
  }

  // Per-user overrides (DENY > ALLOW)
  const userHits = (snapshot.userOverrides || [])
    .map((ov) => {
      const emailHit =
        Boolean(ov.userEmail) &&
        Boolean(subject.email) &&
        ov.userEmail!.toLowerCase() === subject.email!.toLowerCase()
      const nameHit =
        Boolean(ov.userName) &&
        Boolean(subject.userName) &&
        ov.userName!.toLowerCase() === subject.userName!.toLowerCase()
      if (!emailHit && !nameHit) return null
      const pScore = permissionMatches(ov.permission, permission)
      const sScore = scopeMatches(ov.scope, scope)
      if (pScore < 0 || sScore < 0) return null
      return { ov, score: sScore * 10000 + pScore }
    })
    .filter((x): x is NonNullable<typeof x> => x !== null)

  const userDeny = userHits
    .filter((x) => x.ov.effect === 'deny')
    .sort((a, b) => b.score - a.score)[0]
  if (userDeny) {
    trace.push({
      layer: 'user-override-deny',
      matched: true,
      effect: 'deny',
      detail: `Matched user deny override '${userDeny.ov.id}' on scope '${userDeny.ov.scope}'`,
    })
    return {
      allowed: false,
      permission,
      scope,
      onDenied: userDeny.ov.onDenied || defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: userDeny.ov.reason || `Explicitly denied for user on ${scope}`,
      matchedRuleId: userDeny.ov.id,
      source: 'user-override-deny',
      trace,
    }
  }
  trace.push({
    layer: 'user-override-deny',
    matched: false,
    effect: 'skip',
    detail: 'No matching per-user deny override',
  })

  const userAllow = userHits
    .filter((x) => x.ov.effect === 'allow')
    .sort((a, b) => b.score - a.score)[0]
  if (userAllow) {
    trace.push({
      layer: 'user-override-allow',
      matched: true,
      effect: 'allow',
      detail: `Matched user allow override '${userAllow.ov.id}' on scope '${userAllow.ov.scope}'`,
    })
    return {
      allowed: true,
      permission,
      scope,
      onDenied: userAllow.ov.onDenied || defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: userAllow.ov.reason || 'Granted by per-user override',
      matchedRuleId: userAllow.ov.id,
      source: 'user-override-allow',
      trace,
    }
  }
  trace.push({
    layer: 'user-override-allow',
    matched: false,
    effect: 'skip',
    detail: 'No matching per-user allow override',
  })

  // Role grants (DENY > ALLOW)
  const expandedRoles = Array.from(expandRoles(subject, snapshot))
  const effectiveLower = new Set(expandedRoles.map((r) => r.toLowerCase()))
  const roleHits = (snapshot.roleGrants || [])
    .map((g) => {
      if (g.role.trim() !== '*' && !effectiveLower.has(g.role.trim().toLowerCase())) return null
      const pScore = permissionMatches(g.permission, permission)
      const sScore = scopeMatches(g.scope, scope)
      if (pScore < 0 || sScore < 0) return null
      return { g, score: sScore * 10000 + pScore }
    })
    .filter((x): x is NonNullable<typeof x> => x !== null)

  const roleDeny = roleHits
    .filter((x) => x.g.effect === 'deny')
    .sort((a, b) => b.score - a.score)[0]
  if (roleDeny) {
    trace.push({
      layer: 'role-deny',
      matched: true,
      effect: 'deny',
      detail: `Matched role deny '${roleDeny.g.role}' (${roleDeny.g.permission} @ ${roleDeny.g.scope})`,
    })
    return {
      allowed: false,
      permission,
      scope,
      onDenied: roleDeny.g.onDenied || defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: `Role '${roleDeny.g.role}' is denied '${permission}' on ${scope}`,
      matchedRuleId: roleDeny.g.id,
      source: 'role-deny',
      trace,
    }
  }
  trace.push({
    layer: 'role-deny',
    matched: false,
    effect: 'skip',
    detail: `Checked ${expandedRoles.length} effective role(s); no deny rule matched`,
  })

  const roleAllow = roleHits
    .filter((x) => x.g.effect === 'allow')
    .sort((a, b) => b.score - a.score)[0]
  if (roleAllow) {
    trace.push({
      layer: 'role-allow',
      matched: true,
      effect: 'allow',
      detail: `Matched role allow '${roleAllow.g.role}' (${roleAllow.g.permission} @ ${roleAllow.g.scope})`,
    })
    return {
      allowed: true,
      permission,
      scope,
      onDenied: roleAllow.g.onDenied || defaultDenied,
      canEscalate: esc.allowed,
      approverRoles: esc.approverRoles,
      requireReason: esc.requireReason,
      maxZoneTtlSec: esc.maxZoneTtlSec,
      reason: `Allowed via role '${roleAllow.g.role}'`,
      matchedRuleId: roleAllow.g.id,
      source: roleAllow.g.source || 'role-allow',
      trace,
    }
  }
  trace.push({
    layer: 'role-allow',
    matched: false,
    effect: 'skip',
    detail: `No role grant covers '${permission}' on '${scope}'`,
  })

  const approverHint =
    esc.approverRoles.length > 0 ? ` (approvers: ${esc.approverRoles.join(', ')})` : ''
  trace.push({
    layer: 'default-deny',
    matched: true,
    effect: 'deny',
    detail: `Default deny applied (mode: ${defaultDenied})`,
  })
  return {
    allowed: false,
    permission,
    scope,
    onDenied: defaultDenied,
    canEscalate: esc.allowed,
    approverRoles: esc.approverRoles,
    requireReason: esc.requireReason,
    maxZoneTtlSec: esc.maxZoneTtlSec,
    reason: `Requires '${permission}' on ${scope}${approverHint}`,
    source: 'default-deny',
    trace,
  }
}

export function globMatches(pattern: string | null | undefined, value: string | null | undefined): boolean {
  const p = (pattern || '*').trim()
  const v = (value || '').trim()
  if (p === '*' || p === '**') return true
  let out = '^'
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '*' && p[i + 1] === '*') {
      out += '.*'
      i++
    } else if (p[i] === '*') {
      out += '[^/]*'
    } else if (p[i] === '?') {
      out += '.'
    } else {
      out += p[i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    }
  }
  out += '$'
  return new RegExp(out, 'i').test(v)
}

export function matchTargetBindings(
  project: string,
  viewPath: string,
  componentType: string,
  componentName: string,
  styleClasses: string[],
  snapshot: PolicySnapshot,
): TargetBinding[] {
  return (snapshot.targetBindings || [])
    .filter((b) => {
      if (!b.enabled) return false
      const m = b.match || {}
      if (!globMatches(m.project, project)) return false
      if (!globMatches(m.viewPattern, viewPath)) return false
      if (m.componentTypes && m.componentTypes.length > 0 && !m.componentTypes.some((ct) => globMatches(ct, componentType))) {
        return false
      }
      if (m.namePattern && !globMatches(m.namePattern, componentName)) return false
      if (m.excludeNames && m.excludeNames.some((ex) => globMatches(ex, componentName))) return false
      if (m.styleClass && !styleClasses.some((c) => c.toLowerCase() === m.styleClass!.toLowerCase())) return false
      return true
    })
    .sort((a, b) => a.priority - b.priority)
}
