package io.forgeui.rbac.gateway

import io.forgeui.rbac.common.*
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Verifies a supervisor's badge tap or credentials during an escalation workflow.
 * Deployments can plug in Ignition's UserSource / IdP verifier, WorkOS/Entra verifier, or an MES webhook.
 */
interface EscalationIdentityVerifier {
    fun verifyBadge(badgePayload: String): PolicySubject?
    fun verifyCredentials(identifier: String, secret: String): PolicySubject?
}

/**
 * Default verifier used in standalone dev/test or when no external IdP hook is wired:
 * resolves configured demo badges/credentials or delegates to an optional Gateway callback.
 */
class PluggableEscalationVerifier(
    private val customBadgeVerifier: ((String) -> PolicySubject?)? = null,
    private val customCredVerifier: ((String, String) -> PolicySubject?)? = null,
    private val demoEnabled: Boolean = true,
) : EscalationIdentityVerifier {

    private val demoBadges: Map<String, PolicySubject> = mapOf(
        "SUP-1001" to PolicySubject(
            userName = "msupervisor",
            email = "m.supervisor@plant01.local",
            roles = listOf("ops-supervisor"),
            authenticated = true,
        ),
        "CTRL-2001" to PolicySubject(
            userName = "econtrols",
            email = "e.controls@plant01.local",
            roles = listOf("controls-eng"),
            authenticated = true,
        ),
        "ADMIN-9001" to PolicySubject(
            userName = "admin",
            email = "admin@plant01.local",
            roles = listOf("admin"),
            authenticated = true,
        ),
    )

    override fun verifyBadge(badgePayload: String): PolicySubject? {
        val trimmed = badgePayload.trim()
        if (trimmed.isEmpty()) return null
        customBadgeVerifier?.invoke(trimmed)?.let { return it }
        if (demoEnabled) {
            demoBadges[trimmed.uppercase()]?.let { return it }
        }
        return null
    }

    override fun verifyCredentials(identifier: String, secret: String): PolicySubject? {
        val id = identifier.trim()
        if (id.isEmpty() || secret.isEmpty()) return null
        customCredVerifier?.invoke(id, secret)?.let { return it }
        if (demoEnabled && secret == "override") {
            return demoBadges.values.firstOrNull {
                it.userName.equals(id, ignoreCase = true) || it.email.equals(id, ignoreCase = true)
            }
        }
        return null
    }
}

/**
 * Thread-safe Gateway Policy Engine holding:
 * - Last-known-good PolicySnapshot (memory + optional disk cache)
 * - Active session OverrideTokens (single-use & zone-TTL)
 * - Bounded AuditEvent ring buffer (escalations, Tier-2 audit hits, denied requires, matrix edits)
 * - Live change listeners so Perspective components re-evaluate on policy reload without re-login
 */
class RbacPolicyManager(
    private val providers: MutableList<PolicyProvider> = CopyOnWriteArrayList(),
    private val diskCachePath: Path? = null,
    private val staleAfterMs: Long = 5 * 60 * 1000L,
    @Volatile var identityVerifier: EscalationIdentityVerifier = PluggableEscalationVerifier(),
) {
    private val logger = LoggerFactory.getLogger("io.forgeui.rbac.PolicyManager")
    private val snapshotRef = AtomicReference(loadInitialSnapshot())
    private val lastRefreshMs = AtomicLong(System.currentTimeMillis())
    private val versionCounter = AtomicLong(1L)

    private val tokensBySession = ConcurrentHashMap<String, CopyOnWriteArrayList<OverrideToken>>()
    private val auditEvents = ConcurrentLinkedDeque<RbacAuditEvent>()
    private val listeners = CopyOnWriteArrayList<(PolicySnapshot) -> Unit>()

    private val maxAuditEvents = 500

    private fun loadInitialSnapshot(): PolicySnapshot {
        if (diskCachePath != null && Files.exists(diskCachePath)) {
            try {
                return PolicySnapshot.fromJson(Files.readString(diskCachePath))
            } catch (ex: Exception) {
                logger.warn("Failed reading disk policy cache {}: {}", diskCachePath, ex.message)
            }
        }
        return DefaultStarterPolicy.build()
    }

    fun addProvider(provider: PolicyProvider) {
        providers.add(provider)
    }

    fun addChangeListener(listener: (PolicySnapshot) -> Unit): () -> Unit {
        listeners.add(listener)
        return { listeners.remove(listener) }
    }

    fun currentSnapshot(): PolicySnapshot = snapshotRef.get()

    fun isStale(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (providers.isEmpty()) return false
        return (nowMs - lastRefreshMs.get()) > staleAfterMs
    }

    fun reload(): PolicySnapshot {
        val current = snapshotRef.get()
        for (provider in providers) {
            val fetched = provider.fetch(current.version)
            if (fetched != null) {
                applySnapshot(fetched, persist = true)
                lastRefreshMs.set(System.currentTimeMillis())
                logger.info("Loaded RBAC policy version '{}' from provider {}", fetched.version, provider.name)
                return fetched
            }
        }
        lastRefreshMs.set(System.currentTimeMillis())
        return snapshotRef.get()
    }

    fun loadSnapshot(snapshot: PolicySnapshot, persist: Boolean = true): PolicySnapshot {
        applySnapshot(snapshot, persist)
        lastRefreshMs.set(System.currentTimeMillis())
        return snapshot
    }

    fun loadSnapshotJson(json: String): PolicySnapshot {
        val parsed = PolicySnapshot.fromJson(json)
        return loadSnapshot(parsed, persist = true)
    }

    private fun applySnapshot(next: PolicySnapshot, persist: Boolean) {
        snapshotRef.set(next)
        if (persist && diskCachePath != null) {
            try {
                diskCachePath.parent?.let { Files.createDirectories(it) }
                Files.writeString(diskCachePath, next.toJson())
            } catch (ex: Exception) {
                logger.warn("Unable to write disk policy cache {}: {}", diskCachePath, ex.message)
            }
        }
        listeners.forEach { listener ->
            try {
                listener(next)
            } catch (ex: Exception) {
                logger.debug("Policy change listener threw: {}", ex.message)
            }
        }
    }

    fun evaluate(
        subject: PolicySubject,
        permission: String,
        scope: String? = "*",
        nowMs: Long = System.currentTimeMillis(),
    ): PolicyDecision {
        val tokens = activeTokens(subject.sessionId, nowMs)
        return PolicyEvaluator.evaluate(
            subject = subject,
            permission = permission,
            rawScope = scope,
            snapshot = snapshotRef.get(),
            activeTokens = tokens,
            nowMs = nowMs,
            isStale = isStale(nowMs),
        )
    }

    /**
     * Enforces permission server-side, consuming a single-use escalation token if one authorized the call.
     */
    fun require(
        subject: PolicySubject,
        permission: String,
        scope: String? = "*",
        audit: Boolean = true,
        nowMs: Long = System.currentTimeMillis(),
    ): PolicyDecision {
        val decision = evaluate(subject, permission, scope, nowMs)
        if (decision.allowed) {
            decision.overrideTokenId?.let { tokenId ->
                consumeIfSingleUse(subject.sessionId, tokenId)
            }
            return decision
        }
        if (audit) {
            recordAudit(
                RbacAuditEvent(
                    id = "aud-${UUID.randomUUID().toString().take(8)}",
                    timestampEpochMs = nowMs,
                    kind = "REQUIRE_DENIED",
                    requester = subject.email.ifBlank { subject.userName }.ifBlank { "anonymous" },
                    permission = permission,
                    scope = PolicyEvaluator.normalizeScope(scope),
                    allowed = false,
                    reason = decision.reason,
                    detail = "Server-side require() blocked execution",
                ),
            )
        }
        throw PermissionDeniedException(decision)
    }

    /**
     * Verifies a supervisor's badge or credentials and mints a single-use or zone-TTL OverrideToken.
     */
    fun verifyAndGrantEscalation(
        requester: PolicySubject,
        authMode: String,
        badgePayload: String = "",
        identifier: String = "",
        secret: String = "",
        permission: String,
        scope: String? = "*",
        reason: String = "",
        zoneUnlock: Boolean = false,
        requestedTtlSec: Int = 300,
        nowMs: Long = System.currentTimeMillis(),
    ): Pair<OverrideToken?, String> {
        val snap = snapshotRef.get()
        val permSpec = snap.permissions.firstOrNull { it.key.equals(permission, ignoreCase = true) }
        val esc = permSpec?.escalation ?: EscalationPolicy()

        if (esc.requireReason && reason.trim().isEmpty()) {
            return null to "A reason is required for supervisor escalation"
        }

        val approver = when (authMode.lowercase()) {
            "badge" -> identityVerifier.verifyBadge(badgePayload)
            else -> identityVerifier.verifyCredentials(identifier, secret)
        }
        if (approver == null) {
            recordAudit(
                RbacAuditEvent(
                    id = "aud-${UUID.randomUUID().toString().take(8)}",
                    timestampEpochMs = nowMs,
                    kind = "ESCALATION_DENIED",
                    requester = requester.email.ifBlank { requester.userName }.ifBlank { "anonymous" },
                    permission = permission,
                    scope = PolicyEvaluator.normalizeScope(scope),
                    allowed = false,
                    reason = reason,
                    detail = "Supervisor verification failed ($authMode)",
                ),
            )
            return null to "Supervisor badge or credentials could not be verified"
        }

        val (canApprove, msg) = PolicyEvaluator.canApproveEscalation(requester, approver, permission, scope, snap)
        val approverId = approver.email.ifBlank { approver.userName }
        val requesterId = requester.email.ifBlank { requester.userName }.ifBlank { "anonymous" }

        if (!canApprove) {
            recordAudit(
                RbacAuditEvent(
                    id = "aud-${UUID.randomUUID().toString().take(8)}",
                    timestampEpochMs = nowMs,
                    kind = "ESCALATION_DENIED",
                    requester = requesterId,
                    approver = approverId,
                    permission = permission,
                    scope = PolicyEvaluator.normalizeScope(scope),
                    allowed = false,
                    reason = reason,
                    detail = msg,
                ),
            )
            return null to msg
        }

        val effectiveTtlSec = if (zoneUnlock && esc.maxZoneTtlSec > 0) {
            requestedTtlSec.coerceIn(15, esc.maxZoneTtlSec)
        } else {
            0
        }
        val token = grantOverride(
            sessionId = requester.sessionId,
            requester = requesterId,
            approver = approverId,
            permission = permission,
            scope = scope,
            reason = reason,
            ttlSeconds = effectiveTtlSec,
            nowMs = nowMs,
        )
        return token to "Approved by $approverId"
    }

    fun grantOverride(
        sessionId: String,
        requester: String,
        approver: String,
        permission: String,
        scope: String? = "*",
        reason: String = "",
        ttlSeconds: Int = 0,
        nowMs: Long = System.currentTimeMillis(),
    ): OverrideToken {
        val normScope = PolicyEvaluator.normalizeScope(scope)
        val singleUse = ttlSeconds <= 0
        val expiresAt = if (singleUse) nowMs + 120_000L else nowMs + (ttlSeconds * 1000L)
        val token = OverrideToken(
            tokenId = "ovr-${UUID.randomUUID().toString().take(8)}",
            sessionId = sessionId,
            requester = requester,
            approver = approver,
            permission = permission,
            scope = normScope,
            reason = reason,
            singleUse = singleUse,
            expiresAtEpochMs = expiresAt,
        )
        tokensBySession.computeIfAbsent(sessionId) { CopyOnWriteArrayList() }.add(token)
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = nowMs,
                kind = "ESCALATION_GRANTED",
                requester = requester,
                approver = approver,
                permission = permission,
                scope = normScope,
                allowed = true,
                reason = reason,
                detail = if (singleUse) "Single-use override minted (${token.tokenId})" else "Zone override minted for ${ttlSeconds}s (${token.tokenId})",
            ),
        )
        // Notify listeners so zones re-evaluate immediately
        val snap = snapshotRef.get()
        listeners.forEach { it(snap) }
        return token
    }

    fun activeTokens(sessionId: String, nowMs: Long = System.currentTimeMillis()): List<OverrideToken> {
        val list = tokensBySession[sessionId] ?: return emptyList()
        list.removeIf { !it.isActive(nowMs) }
        return list.toList()
    }

    fun consumeIfSingleUse(sessionId: String, tokenId: String) {
        val list = tokensBySession[sessionId] ?: return
        list.firstOrNull { it.tokenId == tokenId }?.let { tok ->
            if (tok.singleUse) {
                tok.consumed = true
            }
        }
    }

    fun revokeOverrides(sessionId: String) {
        tokensBySession.remove(sessionId)
        val snap = snapshotRef.get()
        listeners.forEach { it(snap) }
    }

    fun setRoleOverride(
        role: String,
        permission: String,
        scope: String = "*",
        effect: PolicyEffect = PolicyEffect.ALLOW,
        onDenied: DeniedMode? = null,
        actor: String = "admin",
    ): PolicySnapshot {
        val cur = snapshotRef.get()
        val normScope = PolicyEvaluator.normalizeScope(scope)
        val filtered = cur.roleGrants.filterNot {
            it.role.equals(role, ignoreCase = true) &&
                it.permission.equals(permission, ignoreCase = true) &&
                PolicyEvaluator.normalizeScope(it.scope).equals(normScope, ignoreCase = true)
        }
        val grant = RoleGrant(
            id = "rg-${UUID.randomUUID().toString().take(8)}",
            role = role,
            permission = permission,
            scope = normScope,
            effect = effect,
            onDenied = onDenied,
            source = "live-override",
        )
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            roleGrants = filtered + grant,
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = permission,
                scope = normScope,
                allowed = effect == PolicyEffect.ALLOW,
                detail = "Role '$role' -> ${effect.name} '$permission' on '$normScope'",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun setUserOverride(
        userEmail: String,
        userName: String = "",
        permission: String,
        scope: String = "*",
        effect: PolicyEffect = PolicyEffect.ALLOW,
        reason: String = "",
        actor: String = "admin",
    ): PolicySnapshot {
        val cur = snapshotRef.get()
        val normScope = PolicyEvaluator.normalizeScope(scope)
        val filtered = cur.userOverrides.filterNot {
            ((userEmail.isNotBlank() && it.userEmail.equals(userEmail, ignoreCase = true)) ||
                (userName.isNotBlank() && it.userName.equals(userName, ignoreCase = true))) &&
                it.permission.equals(permission, ignoreCase = true) &&
                PolicyEvaluator.normalizeScope(it.scope).equals(normScope, ignoreCase = true)
        }
        val ov = UserOverride(
            id = "uo-${UUID.randomUUID().toString().take(8)}",
            userEmail = userEmail,
            userName = userName,
            permission = permission,
            scope = normScope,
            effect = effect,
            reason = reason,
        )
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            userOverrides = filtered + ov,
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = permission,
                scope = normScope,
                allowed = effect == PolicyEffect.ALLOW,
                reason = reason,
                detail = "User '${userEmail.ifBlank { userName }}' -> ${effect.name} '$permission' on '$normScope'",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun removeRoleGrant(
        role: String,
        permission: String,
        scope: String = "*",
        actor: String = "admin",
    ): PolicySnapshot {
        val cur = snapshotRef.get()
        val normScope = PolicyEvaluator.normalizeScope(scope)
        val filtered = cur.roleGrants.filterNot {
            it.role.equals(role, ignoreCase = true) &&
                it.permission.equals(permission, ignoreCase = true) &&
                PolicyEvaluator.normalizeScope(it.scope).equals(normScope, ignoreCase = true)
        }
        if (filtered.size == cur.roleGrants.size) return cur
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            roleGrants = filtered,
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = permission,
                scope = normScope,
                allowed = false,
                detail = "Removed grant for role '$role' on '$permission' ($normScope)",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun removeUserOverride(id: String, actor: String = "admin"): PolicySnapshot {
        val cur = snapshotRef.get()
        val removed = cur.userOverrides.firstOrNull { it.id == id } ?: return cur
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            userOverrides = cur.userOverrides.filterNot { it.id == id },
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = removed.permission,
                scope = removed.scope,
                allowed = false,
                detail = "Removed user override '${removed.id}' (${removed.userEmail.ifBlank { removed.userName }})",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun saveTargetBinding(binding: TargetBinding, actor: String = "admin"): PolicySnapshot {
        val cur = snapshotRef.get()
        val normalized = if (binding.id.isBlank()) {
            binding.copy(id = "tb-${UUID.randomUUID().toString().take(8)}")
        } else {
            binding
        }
        val filtered = cur.targetBindings.filterNot { it.id == normalized.id }
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            targetBindings = (filtered + normalized).sortedBy { it.priority },
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = normalized.permission,
                scope = normalized.match.viewPattern,
                enforcement = normalized.enforcement.name.lowercase(),
                allowed = normalized.enabled,
                detail = "Saved Tier-${normalized.tier} binding '${normalized.id}' (${normalized.enforcement.name}, enabled=${normalized.enabled})",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun removeTargetBinding(id: String, actor: String = "admin"): PolicySnapshot {
        val cur = snapshotRef.get()
        val removed = cur.targetBindings.firstOrNull { it.id == id } ?: return cur
        val next = cur.copy(
            version = "live-${versionCounter.incrementAndGet()}",
            generatedAt = Instant.now().toString(),
            targetBindings = cur.targetBindings.filterNot { it.id == id },
        )
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "POLICY_MUTATION",
                requester = actor,
                permission = removed.permission,
                scope = removed.match.viewPattern,
                allowed = false,
                detail = "Removed target binding '${removed.id}'",
            ),
        )
        return loadSnapshot(next, persist = true)
    }

    fun recordTier2AuditHit(
        requester: String,
        permission: String,
        scope: String,
        viewPath: String,
        componentName: String,
        enforcement: EnforcementMode,
        allowed: Boolean,
    ) {
        recordAudit(
            RbacAuditEvent(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                timestampEpochMs = System.currentTimeMillis(),
                kind = "TIER2_AUDIT_HIT",
                requester = requester,
                permission = permission,
                scope = PolicyEvaluator.normalizeScope(scope),
                viewPath = viewPath,
                componentName = componentName,
                enforcement = enforcement.name.lowercase(),
                allowed = allowed,
                detail = if (enforcement == EnforcementMode.AUDIT && !allowed) {
                    "[AUDIT DRY-RUN] Would have blocked '$componentName' on '$viewPath'"
                } else {
                    "Tier-2 evaluated '$componentName' on '$viewPath'"
                },
            ),
        )
    }

    fun recordAudit(event: RbacAuditEvent) {
        auditEvents.addFirst(event)
        while (auditEvents.size > maxAuditEvents) {
            auditEvents.pollLast()
        }
        logger.info(
            "RBAC [{}] requester={} approver={} perm={} scope={} allowed={} detail={}",
            event.kind,
            event.requester,
            event.approver,
            event.permission,
            event.scope,
            event.allowed,
            event.detail,
        )
    }

    fun recentAuditEvents(limit: Int = 100): List<RbacAuditEvent> =
        auditEvents.take(limit.coerceIn(1, maxAuditEvents))

    companion object {
        @Volatile
        var instance: RbacPolicyManager = RbacPolicyManager()
    }
}

class PermissionDeniedException(val decision: PolicyDecision) :
    SecurityException("RBAC denied '${decision.permission}' on '${decision.scope}': ${decision.reason}")
