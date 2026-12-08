package io.forgeui.rbac.gateway

import com.inductiveautomation.ignition.common.gson.JsonArray
import com.inductiveautomation.ignition.common.gson.JsonObject
import com.inductiveautomation.ignition.common.script.builtin.KeywordArgs
import com.inductiveautomation.perspective.gateway.api.Component
import com.inductiveautomation.perspective.gateway.api.ComponentModelDelegate
import com.inductiveautomation.perspective.gateway.api.ComponentModelDelegateFactory
import com.inductiveautomation.perspective.gateway.api.ScriptCallable
import com.inductiveautomation.perspective.gateway.messages.EventFiredMsg
import io.forgeui.rbac.common.*
import org.python.core.PyObject
import org.slf4j.LoggerFactory

/**
 * Shared Perspective ComponentModelDelegate for `forge.rbac.zone`, `forge.rbac.gate`,
 * and `forge.rbac.escalation-host`.
 *
 * Bridges live Perspective sessions to the Gateway's RbacPolicyManager over Perspective's
 * native WebSocket RPC channel:
 * - Pushes PolicySnapshot updates immediately when policy or session override tokens change
 * - Evaluates requests on the Gateway using the real session identity (or explicit demo `subjectOverride`)
 * - Verifies supervisor escalations and mints/revokes OverrideTokens server-side
 */
open class RbacComponentDelegate(
    component: Component,
    private val managerProvider: () -> RbacPolicyManager = { RbacPolicyManager.instance },
) : ComponentModelDelegate(component) {

    private val logger = LoggerFactory.getLogger("io.forgeui.rbac.Delegate")
    @Volatile private var unsubscribe: (() -> Unit)? = null

    override fun onStartup() {
        unsubscribe = managerProvider().addChangeListener { snapshot ->
            pushStateToClient(snapshot)
        }
        pushStateToClient(managerProvider().currentSnapshot())
    }

    override fun onShutdown() {
        unsubscribe?.invoke()
        unsubscribe = null
    }

    override fun handleEvent(message: EventFiredMsg) {
        val eventName = message.eventName
        val payload = message.event ?: JsonObject()
        when (eventName) {
            MSG_SYNC_REQUEST -> pushStateToClient(managerProvider().currentSnapshot())
            MSG_EVALUATE -> handleEvaluate(payload)
            MSG_VERIFY_ESCALATION -> handleVerifyEscalation(payload)
            MSG_REVOKE_OVERRIDE -> handleRevokeOverride()
            MSG_TIER2_AUDIT -> handleTier2Audit(payload)
            MSG_ADMIN_MUTATE -> handleAdminMutate(payload)
            else -> logger.debug("Unhandled RBAC delegate event: {}", eventName)
        }
    }

    @ScriptCallable
    fun refresh() {
        pushStateToClient(managerProvider().currentSnapshot())
    }

    @ScriptCallable
    fun revokeOverride() {
        handleRevokeOverride()
    }

    @ScriptCallable
    fun getAuditLog(): PyObject =
        RbacScriptModule.gsonToPy(PolicySnapshot.GSON.toJsonTree(managerProvider().recentAuditEvents(50)))

    @ScriptCallable
    @KeywordArgs(
        names = ["permission", "scope", "requester", "zoneUnlock"],
        types = [String::class, String::class, String::class, Boolean::class],
    )
    fun openEscalation(args: Array<PyObject>, keywords: Array<String>) {
        val p = PyArgs(args, keywords)
        val payload = JsonObject().apply {
            addProperty("permission", p.requireString("permission", 0))
            addProperty("scope", p.stringOrDefault("scope", 1, "*"))
            addProperty("requester", p.stringOrDefault("requester", 2, resolveSessionSubject(null).email))
            addProperty("zoneUnlock", p.boolOrDefault("zoneUnlock", 3, false))
        }
        fireEvent(MSG_OPEN_ESCALATION, payload)
    }

    private fun pushStateToClient(snapshot: PolicySnapshot) {
        val mgr = managerProvider()
        val subject = resolveSessionSubject(null)
        val tokens = mgr.activeTokens(subject.sessionId)
        val msg = JsonObject().apply {
            add("snapshot", snapshot.toJsonObject())
            add("subject", PolicySnapshot.GSON.toJsonTree(subject))
            add("activeTokens", PolicySnapshot.GSON.toJsonTree(tokens))
            add("auditEvents", PolicySnapshot.GSON.toJsonTree(mgr.recentAuditEvents(100)))
            addProperty("stale", mgr.isStale())
        }
        try {
            fireEvent(MSG_STATE_PUSH, msg)
        } catch (ex: Exception) {
            logger.debug("Could not push RBAC state to component: {}", ex.message)
        }
    }

    private fun handleEvaluate(payload: JsonObject) {
        val requestId = payload.get("requestId")?.asString ?: ""
        val permission = payload.get("permission")?.asString ?: ""
        val scope = payload.get("scope")?.asString ?: "*"
        val subjectOverride = payload.getAsJsonObject("subjectOverride")
        val subject = resolveSessionSubject(subjectOverride)
        val decision = managerProvider().evaluate(subject, permission, scope)
        val response = JsonObject().apply {
            addProperty("requestId", requestId)
            add("decision", decision.toJsonObject())
        }
        fireEvent(MSG_EVALUATE_RESULT, response)
    }

    private fun handleVerifyEscalation(payload: JsonObject) {
        val requestId = payload.get("requestId")?.asString ?: ""
        val authMode = payload.get("authMode")?.asString ?: "badge"
        val badgePayload = payload.get("badgePayload")?.asString ?: ""
        val identifier = payload.get("identifier")?.asString ?: ""
        val secret = payload.get("secret")?.asString ?: ""
        val permission = payload.get("permission")?.asString ?: ""
        val scope = payload.get("scope")?.asString ?: "*"
        val reason = payload.get("reason")?.asString ?: ""
        val zoneUnlock = payload.get("zoneUnlock")?.asBoolean ?: false
        val ttlSec = payload.get("ttlSec")?.asInt ?: 300
        val subjectOverride = payload.getAsJsonObject("subjectOverride")
        val requester = resolveSessionSubject(subjectOverride)

        val (token, message) = managerProvider().verifyAndGrantEscalation(
            requester = requester,
            authMode = authMode,
            badgePayload = badgePayload,
            identifier = identifier,
            secret = secret,
            permission = permission,
            scope = scope,
            reason = reason,
            zoneUnlock = zoneUnlock,
            requestedTtlSec = ttlSec,
        )

        val response = JsonObject().apply {
            addProperty("requestId", requestId)
            addProperty("approved", token != null)
            addProperty("message", message)
            if (token != null) {
                add("token", PolicySnapshot.GSON.toJsonTree(token))
            }
        }
        fireEvent(MSG_ESCALATION_RESULT, response)
    }

    private fun handleRevokeOverride() {
        val subject = resolveSessionSubject(null)
        managerProvider().revokeOverrides(subject.sessionId)
    }

    private fun handleTier2Audit(payload: JsonObject) {
        val permission = payload.get("permission")?.asString ?: ""
        val scope = payload.get("scope")?.asString ?: "*"
        val viewPath = payload.get("viewPath")?.asString ?: ""
        val componentName = payload.get("componentName")?.asString ?: ""
        val enforcement = if (payload.get("enforcement")?.asString.equals("enforce", ignoreCase = true)) {
            EnforcementMode.ENFORCE
        } else {
            EnforcementMode.AUDIT
        }
        val allowed = payload.get("allowed")?.asBoolean ?: false
        val subject = resolveSessionSubject(payload.getAsJsonObject("subjectOverride"))
        val requester = subject.email.ifBlank { subject.userName }.ifBlank { "anonymous" }
        managerProvider().recordTier2AuditHit(
            requester = requester,
            permission = permission,
            scope = scope,
            viewPath = viewPath,
            componentName = componentName,
            enforcement = enforcement,
            allowed = allowed,
        )
    }

    private fun handleAdminMutate(payload: JsonObject) {
        val mgr = managerProvider()
        val action = payload.get("action")?.asString ?: return
        val subject = resolveSessionSubject(null)
        val actor = subject.email.ifBlank { subject.userName }.ifBlank { "admin" }
        when (action) {
            "setRoleGrant" -> {
                val role = payload.get("role")?.asString ?: return
                val permission = payload.get("permission")?.asString ?: return
                val scope = payload.get("scope")?.asString ?: "*"
                val effectStr = payload.get("effect")?.asString ?: "allow"
                val effect = if (effectStr.equals("deny", ignoreCase = true)) PolicyEffect.DENY else PolicyEffect.ALLOW
                val onDenied = payload.get("onDenied")?.takeIf { !it.isJsonNull }?.asString?.let {
                    runCatching { DeniedMode.valueOf(it.uppercase()) }.getOrNull()
                }
                mgr.setRoleOverride(role, permission, scope, effect, onDenied, actor)
            }
            "removeRoleGrant" -> {
                val role = payload.get("role")?.asString ?: return
                val permission = payload.get("permission")?.asString ?: return
                val scope = payload.get("scope")?.asString ?: "*"
                mgr.removeRoleGrant(role, permission, scope, actor)
            }
            "setUserOverride" -> {
                val userEmail = payload.get("userEmail")?.takeIf { !it.isJsonNull }?.asString ?: ""
                val userName = payload.get("userName")?.takeIf { !it.isJsonNull }?.asString ?: ""
                val permission = payload.get("permission")?.asString ?: return
                val scope = payload.get("scope")?.asString ?: "*"
                val effectStr = payload.get("effect")?.asString ?: "allow"
                val effect = if (effectStr.equals("deny", ignoreCase = true)) PolicyEffect.DENY else PolicyEffect.ALLOW
                val reason = payload.get("reason")?.takeIf { !it.isJsonNull }?.asString ?: ""
                mgr.setUserOverride(userEmail, userName, permission, scope, effect, reason, actor)
            }
            "removeUserOverride" -> {
                val id = payload.get("id")?.asString ?: return
                mgr.removeUserOverride(id, actor)
            }
            "saveTargetBinding" -> {
                val bindingJson = payload.getAsJsonObject("binding") ?: return
                val binding = PolicySnapshot.GSON.fromJson(bindingJson, TargetBinding::class.java) ?: return
                mgr.saveTargetBinding(binding, actor)
            }
            "removeTargetBinding" -> {
                val id = payload.get("id")?.asString ?: return
                mgr.removeTargetBinding(id, actor)
            }
            "reload" -> {
                mgr.reload()
                pushStateToClient(mgr.currentSnapshot())
            }
        }
    }

    internal fun resolveSessionSubject(override: JsonObject?): PolicySubject {
        val sessionId = safeSessionId()
        if (override != null && override.size() > 0) {
            val roles = mutableListOf<String>()
            val rolesEl = override.get("roles")
            if (rolesEl is JsonArray) {
                rolesEl.forEach { el ->
                    if (!el.isJsonNull) roles.add(el.asString)
                }
            }
            val email = override.get("email")?.takeIf { !it.isJsonNull }?.asString ?: ""
            val userName = override.get("userName")?.takeIf { !it.isJsonNull }?.asString ?: ""
            val authenticated = override.get("authenticated")?.takeIf { !it.isJsonNull }?.asBoolean
                ?: (roles.isNotEmpty() || email.isNotEmpty() || userName.isNotEmpty())
            return PolicySubject(
                userName = userName,
                email = email,
                roles = roles,
                sessionId = sessionId,
                authenticated = authenticated,
            )
        }

        return try {
            val auth = component.session.webAuthStatus
            val userOpt = auth.user
            val userName = if (userOpt.isPresent) userOpt.get().userName ?: "" else ""
            val email = if (userOpt.isPresent) userOpt.get().email.orElse("") else ""
            val roles = if (userOpt.isPresent) userOpt.get().roles.toList() else emptyList()
            val secLevels = auth.securityLevels
                .flatMap { cfg -> cfg.toPaths().map { path -> path.joinToString("/") } }
            PolicySubject(
                userName = userName,
                email = email,
                roles = roles,
                securityLevels = secLevels,
                sessionId = sessionId,
                authenticated = auth.isAuthenticated,
            )
        } catch (_: Throwable) {
            PolicySubject(sessionId = sessionId, authenticated = false)
        }
    }

    private fun safeSessionId(): String = try {
        component.session.sessionId.toString()
    } catch (_: Throwable) {
        "local-session"
    }

    companion object {
        const val MSG_SYNC_REQUEST = "rbac-sync-request"
        const val MSG_STATE_PUSH = "rbac-state-push"
        const val MSG_EVALUATE = "rbac-evaluate"
        const val MSG_EVALUATE_RESULT = "rbac-evaluate-result"
        const val MSG_VERIFY_ESCALATION = "rbac-verify-escalation"
        const val MSG_ESCALATION_RESULT = "rbac-escalation-result"
        const val MSG_REVOKE_OVERRIDE = "rbac-revoke-override"
        const val MSG_TIER2_AUDIT = "rbac-tier2-audit"
        const val MSG_OPEN_ESCALATION = "rbac-open-escalation"
        const val MSG_ADMIN_MUTATE = "rbac-admin-mutate"
    }
}

object RbacDelegateRegistry {
    fun factoryFor(componentId: String): ComponentModelDelegateFactory =
        when (componentId) {
            RbacComponents.ZONE.id,
            RbacComponents.GATE.id,
            RbacComponents.ESCALATION_HOST.id,
            RbacComponents.ADMIN_MATRIX.id -> ComponentModelDelegateFactory { comp -> RbacComponentDelegate(comp) }
            else -> ComponentModelDelegateFactory { comp -> RbacComponentDelegate(comp) }
        }
}
