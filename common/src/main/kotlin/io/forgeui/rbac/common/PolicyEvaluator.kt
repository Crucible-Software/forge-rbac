package io.forgeui.rbac.common

import java.util.ArrayDeque

/**
 * Pure, deterministic RBAC evaluator supporting:
 * - Role alias normalization (bridging legacy Ignition roles & IdP/MES roles)
 * - Transitive downward roleHierarchy expansion (cycle-safe)
 * - Wildcard permission keys (`equipment.*`, `*`)
 * - ISA-95 asset path prefix matching with automatic `[Provider]` tag prefix stripping
 * - 6-step precedence: Escalation Token > User Deny > User Allow > Role Deny > Role Allow > Default Deny
 * - Full step-by-step explain trace for the Live Matrix Simulator
 */
object PolicyEvaluator {

    private val TAG_PROVIDER_PREFIX = Regex("^\\[[^\\]]+\\]")

    fun normalizeScope(raw: String?): String {
        if (raw.isNullOrBlank()) return "*"
        val stripped = TAG_PROVIDER_PREFIX.replace(raw.trim(), "")
            .replace('\\', '/')
            .trim('/')
            .replace(Regex("/+"), "/")
        return if (stripped.isEmpty()) "*" else stripped
    }

    /**
     * Returns specificity score >= 0 if [pattern] covers [target], or -1 if no match.
     * Exact match outranks wildcard prefix; deeper prefix outranks shallower prefix; `*` scores 0.
     */
    fun scopeMatches(patternRaw: String?, targetRaw: String?): Int {
        val pattern = normalizeScope(patternRaw)
        val target = normalizeScope(targetRaw)

        if (pattern == "*" || pattern == "**") return 0
        if (target == "*" || target == "**") return if (pattern == "*") 0 else -1

        val pLower = pattern.lowercase()
        val tLower = target.lowercase()

        if (pLower == tLower) {
            return 1000 + pLower.count { it == '/' }
        }

        val prefixWild = when {
            pLower.endsWith("/**") -> pLower.removeSuffix("/**")
            pLower.endsWith("/*") -> pLower.removeSuffix("/*")
            else -> null
        }

        if (prefixWild != null) {
            if (prefixWild.isEmpty()) return 0
            if (tLower == prefixWild || tLower.startsWith("$prefixWild/")) {
                return 100 + prefixWild.count { it == '/' } + 1
            }
        }

        return -1
    }

    /**
     * Returns specificity score >= 0 if [pattern] matches [requested], or -1 if no match.
     */
    fun permissionMatches(patternRaw: String?, requestedRaw: String?): Int {
        val pattern = (patternRaw ?: "").trim().lowercase()
        val requested = (requestedRaw ?: "").trim().lowercase()
        if (pattern.isEmpty() || requested.isEmpty()) return -1
        if (pattern == "*") return 0
        if (pattern == requested) return 1000
        if (pattern.endsWith(".*")) {
            val base = pattern.removeSuffix(".*")
            if (requested == base || requested.startsWith("$base.")) {
                return 100 + base.count { it == '.' } + 1
            }
        }
        return -1
    }

    /**
     * Resolves all effective roles for [subject]:
     * direct roles + `Authenticated/Roles/<role>` security levels -> `roleAliases` -> downward `roleHierarchy`.
     */
    fun expandRoles(subject: PolicySubject, snapshot: PolicySnapshot): Set<String> {
        val aliasesLower = snapshot.roleAliases.entries.associate { (k, v) -> k.trim().lowercase() to v.trim() }
        val hierarchyLower = snapshot.roleHierarchy.entries.associate { (k, v) -> k.trim().lowercase() to v }

        val seed = linkedSetOf<String>()
        for (r in subject.roles) {
            val trimmed = r.trim()
            if (trimmed.isNotEmpty()) seed.add(trimmed)
        }
        for (lvl in subject.securityLevels) {
            val parts = lvl.trim().split('/')
            val rolesIdx = parts.indexOfFirst { it.equals("Roles", ignoreCase = true) }
            if (rolesIdx >= 0 && rolesIdx + 1 < parts.size) {
                val roleName = parts[rolesIdx + 1].trim()
                if (roleName.isNotEmpty()) seed.add(roleName)
            }
        }

        val effective = linkedSetOf<String>()
        val queue = ArrayDeque<String>()

        fun enqueue(role: String) {
            val trimmed = role.trim()
            if (trimmed.isEmpty()) return
            val canonical = aliasesLower[trimmed.lowercase()] ?: trimmed
            if (effective.add(canonical)) {
                queue.add(canonical)
            }
            // Keep original role name too so grants targeting raw legacy names still match
            if (canonical != trimmed && effective.add(trimmed)) {
                queue.add(trimmed)
            }
        }

        seed.forEach(::enqueue)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            val children = hierarchyLower[current.lowercase()] ?: emptyList()
            children.forEach(::enqueue)
        }
        return effective
    }

    fun evaluate(
        subject: PolicySubject,
        permission: String,
        rawScope: String? = "*",
        snapshot: PolicySnapshot,
        activeTokens: List<OverrideToken> = emptyList(),
        nowMs: Long = System.currentTimeMillis(),
        isStale: Boolean = false,
    ): PolicyDecision {
        val scope = normalizeScope(rawScope)
        val permSpec = snapshot.permissions.firstOrNull { it.key.equals(permission, ignoreCase = true) }
        val esc = permSpec?.escalation ?: EscalationPolicy()
        val defaultDeniedMode = permSpec?.defaultOnDenied ?: if (esc.allowed) DeniedMode.ESCALATE else DeniedMode.DISABLE
        val trace = mutableListOf<TraceStep>()

        // 0. Stale snapshot fail-closed check
        if (isStale && permSpec?.defaultOnStale == StaleMode.FAIL_CLOSED) {
            trace += TraceStep(
                layer = "stale-guard",
                matched = true,
                effect = "deny",
                detail = "Policy cache is stale and permission '$permission' is configured fail-closed",
            )
            return PolicyDecision(
                allowed = false,
                permission = permission,
                scope = scope,
                onDenied = DeniedMode.DISABLE,
                canEscalate = false,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = "Policy source offline — '$permission' requires live verification (fail-closed)",
                source = "stale-fail-closed",
                trace = trace,
            )
        }

        // 1. Active Escalation Override Token
        val matchingToken = activeTokens.firstOrNull { tok ->
            tok.isActive(nowMs) &&
                (tok.sessionId.isEmpty() || tok.sessionId == subject.sessionId) &&
                permissionMatches(tok.permission, permission) >= 0 &&
                scopeMatches(tok.scope, scope) >= 0
        }
        if (matchingToken != null) {
            trace += TraceStep(
                layer = "escalation-token",
                matched = true,
                effect = "allow",
                detail = "Active override ${matchingToken.tokenId} approved by ${matchingToken.approver} (${matchingToken.reason})",
            )
            return PolicyDecision(
                allowed = true,
                permission = permission,
                scope = scope,
                onDenied = defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = "Approved via supervisor override (${matchingToken.approver})",
                matchedRuleId = matchingToken.tokenId,
                source = "escalation",
                overrideBy = matchingToken.approver,
                overrideTokenId = matchingToken.tokenId,
                overrideExpiresAtMs = if (matchingToken.expiresAtEpochMs > 0) matchingToken.expiresAtEpochMs else null,
                trace = trace,
            )
        }

        // Unauthenticated users cannot match user/role grants (unless explicit anonymous grant exists)
        if (!subject.authenticated && subject.roles.isEmpty() && subject.email.isBlank() && subject.userName.isBlank()) {
            trace += TraceStep(
                layer = "auth-check",
                matched = true,
                effect = "deny",
                detail = "Session is unauthenticated",
            )
            return PolicyDecision(
                allowed = false,
                permission = permission,
                scope = scope,
                onDenied = defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = "Sign in required for '$permission' on $scope",
                source = "unauthenticated",
                trace = trace,
            )
        }

        // 2 & 3. Per-User Overrides (Explicit DENY beats ALLOW)
        val userMatches = snapshot.userOverrides.mapNotNull { ov ->
            val emailHit = ov.userEmail.isNotBlank() && subject.email.equals(ov.userEmail, ignoreCase = true)
            val nameHit = ov.userName.isNotBlank() && subject.userName.equals(ov.userName, ignoreCase = true)
            if (!emailHit && !nameHit) return@mapNotNull null
            val pScore = permissionMatches(ov.permission, permission)
            val sScore = scopeMatches(ov.scope, scope)
            if (pScore < 0 || sScore < 0) return@mapNotNull null
            Triple(ov, pScore, sScore)
        }

        val userDeny = userMatches
            .filter { it.first.effect == PolicyEffect.DENY }
            .maxByOrNull { it.third * 10000 + it.second }
        if (userDeny != null) {
            val ov = userDeny.first
            trace += TraceStep(
                layer = "user-override-deny",
                matched = true,
                effect = "deny",
                detail = "Per-user DENY (${ov.id}) on scope '${ov.scope}': ${ov.reason}",
            )
            return PolicyDecision(
                allowed = false,
                permission = permission,
                scope = scope,
                onDenied = ov.onDenied ?: defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = ov.reason.ifBlank { "Access explicitly denied for user on $scope" },
                matchedRuleId = ov.id,
                source = "user-override-deny",
                trace = trace,
            )
        }

        val userAllow = userMatches
            .filter { it.first.effect == PolicyEffect.ALLOW }
            .maxByOrNull { it.third * 10000 + it.second }
        if (userAllow != null) {
            val ov = userAllow.first
            trace += TraceStep(
                layer = "user-override-allow",
                matched = true,
                effect = "allow",
                detail = "Per-user ALLOW (${ov.id}) on scope '${ov.scope}': ${ov.reason}",
            )
            return PolicyDecision(
                allowed = true,
                permission = permission,
                scope = scope,
                onDenied = ov.onDenied ?: defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = ov.reason.ifBlank { "Granted by per-user override" },
                matchedRuleId = ov.id,
                source = "user-override-allow",
                trace = trace,
            )
        }

        // 4 & 5. Role Grants (with aliases + hierarchy expansion; DENY beats ALLOW)
        val effectiveRoles = expandRoles(subject, snapshot)
        val effectiveLower = effectiveRoles.map { it.lowercase() }.toSet()
        trace += TraceStep(
            layer = "role-expansion",
            matched = effectiveRoles.isNotEmpty(),
            effect = "info",
            detail = "Expanded roles: ${effectiveRoles.joinToString(", ").ifEmpty { "(none)" }}",
        )

        val roleMatches = snapshot.roleGrants.mapNotNull { g ->
            if (g.role.trim().lowercase() !in effectiveLower && g.role.trim() != "*") return@mapNotNull null
            val pScore = permissionMatches(g.permission, permission)
            val sScore = scopeMatches(g.scope, scope)
            if (pScore < 0 || sScore < 0) return@mapNotNull null
            Triple(g, pScore, sScore)
        }

        val roleDeny = roleMatches
            .filter { it.first.effect == PolicyEffect.DENY }
            .maxByOrNull { it.third * 10000 + it.second }
        if (roleDeny != null) {
            val g = roleDeny.first
            trace += TraceStep(
                layer = "role-deny",
                matched = true,
                effect = "deny",
                detail = "Role '${g.role}' DENY (${g.id}, ${g.source}) on scope '${g.scope}'",
            )
            return PolicyDecision(
                allowed = false,
                permission = permission,
                scope = scope,
                onDenied = g.onDenied ?: defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = "Role '${g.role}' is denied '$permission' on $scope",
                matchedRuleId = g.id,
                source = "role-deny",
                trace = trace,
            )
        }

        val roleAllow = roleMatches
            .filter { it.first.effect == PolicyEffect.ALLOW }
            .maxByOrNull { it.third * 10000 + it.second }
        if (roleAllow != null) {
            val g = roleAllow.first
            trace += TraceStep(
                layer = "role-allow",
                matched = true,
                effect = "allow",
                detail = "Role '${g.role}' ALLOW (${g.id}, ${g.source}) on scope '${g.scope}'",
            )
            return PolicyDecision(
                allowed = true,
                permission = permission,
                scope = scope,
                onDenied = g.onDenied ?: defaultDeniedMode,
                canEscalate = esc.allowed,
                approverRoles = esc.approverRoles,
                requireReason = esc.requireReason,
                maxZoneTtlSec = esc.maxZoneTtlSec,
                reason = "Allowed via role '${g.role}' (${g.source})",
                matchedRuleId = g.id,
                source = g.source,
                trace = trace,
            )
        }

        // 6. Default DENY
        val rolesHint = if (esc.approverRoles.isNotEmpty()) {
            " (approvers: ${esc.approverRoles.joinToString(", ")})"
        } else {
            ""
        }
        trace += TraceStep(
            layer = "default-deny",
            matched = true,
            effect = "deny",
            detail = "No matching allow rule for '$permission' on '$scope'",
        )
        return PolicyDecision(
            allowed = false,
            permission = permission,
            scope = scope,
            onDenied = defaultDeniedMode,
            canEscalate = esc.allowed,
            approverRoles = esc.approverRoles,
            requireReason = esc.requireReason,
            maxZoneTtlSec = esc.maxZoneTtlSec,
            reason = "Requires '$permission' on $scope$rolesHint",
            source = "default-deny",
            trace = trace,
        )
    }

    /**
     * Checks if [approver] is authorized to approve an escalation for [permission] on [rawScope].
     */
    fun canApproveEscalation(
        requester: PolicySubject,
        approver: PolicySubject,
        permission: String,
        rawScope: String?,
        snapshot: PolicySnapshot,
    ): Pair<Boolean, String> {
        val permSpec = snapshot.permissions.firstOrNull { it.key.equals(permission, ignoreCase = true) }
        val esc = permSpec?.escalation ?: EscalationPolicy()
        if (!esc.allowed) {
            return false to "Escalation is not permitted for '$permission'"
        }
        val samePerson = (requester.email.isNotBlank() && requester.email.equals(approver.email, ignoreCase = true)) ||
            (requester.userName.isNotBlank() && requester.userName.equals(approver.userName, ignoreCase = true))
        if (samePerson && !esc.allowSelfEscalation) {
            return false to "Self-escalation is not allowed for '$permission'; a second authorized approver is required"
        }

        val approverRoles = expandRoles(approver, snapshot).map { it.lowercase() }.toSet()
        if (esc.approverRoles.isNotEmpty()) {
            val allowedApproverLower = esc.approverRoles.map { it.trim().lowercase() }.toSet()
            if (approverRoles.any { it in allowedApproverLower }) {
                return true to "Approver role verified"
            }
        }
        // Also permit if approver directly holds the permission itself
        val directDecision = evaluate(approver, permission, rawScope, snapshot)
        if (directDecision.allowed) {
            return true to "Approver holds '$permission' directly"
        }
        return false to "Approver lacks required role (${esc.approverRoles.joinToString(", ")}) for '$permission'"
    }

    fun matchTargetBindings(
        project: String,
        viewPath: String,
        componentType: String,
        componentName: String,
        styleClasses: List<String>,
        snapshot: PolicySnapshot,
    ): List<TargetBinding> {
        return snapshot.targetBindings
            .asSequence()
            .filter { it.enabled }
            .filter { binding ->
                val m = binding.match
                globMatches(m.project, project) &&
                    globMatches(m.viewPattern, viewPath) &&
                    (m.componentTypes.isEmpty() || m.componentTypes.any { globMatches(it, componentType) }) &&
                    (m.namePattern.isNullOrBlank() || globMatches(m.namePattern, componentName)) &&
                    m.excludeNames.none { globMatches(it, componentName) } &&
                    (m.styleClass.isNullOrBlank() || styleClasses.any { it.equals(m.styleClass, ignoreCase = true) })
            }
            .sortedBy { it.priority }
            .toList()
    }

    fun globMatches(pattern: String?, value: String?): Boolean {
        val p = (pattern ?: "*").trim()
        val v = (value ?: "").trim()
        if (p == "*" || p == "**") return true
        val regexStr = buildString {
            append("^")
            var i = 0
            while (i < p.length) {
                when {
                    p.startsWith("**", i) -> {
                        append(".*")
                        i += 2
                    }
                    p[i] == '*' -> {
                        append("[^/]*")
                        i += 1
                    }
                    p[i] == '?' -> {
                        append(".")
                        i += 1
                    }
                    else -> {
                        append(Regex.escape(p[i].toString()))
                        i += 1
                    }
                }
            }
            append("$")
        }
        return Regex(regexStr, RegexOption.IGNORE_CASE).matches(v)
    }
}
