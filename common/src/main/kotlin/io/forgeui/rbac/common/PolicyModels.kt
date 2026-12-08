package io.forgeui.rbac.common

import com.inductiveautomation.ignition.common.gson.Gson
import com.inductiveautomation.ignition.common.gson.GsonBuilder
import com.inductiveautomation.ignition.common.gson.JsonObject
import com.inductiveautomation.ignition.common.gson.annotations.SerializedName

enum class PolicyEffect {
    @SerializedName(value = "allow", alternate = ["ALLOW"])
    ALLOW,

    @SerializedName(value = "deny", alternate = ["DENY"])
    DENY,
}

enum class DeniedMode {
    @SerializedName(value = "hide", alternate = ["HIDE"])
    HIDE,

    @SerializedName(value = "disable", alternate = ["DISABLE"])
    DISABLE,

    @SerializedName(value = "readonly", alternate = ["READONLY"])
    READONLY,

    @SerializedName(value = "escalate", alternate = ["ESCALATE"])
    ESCALATE,
}

enum class EnforcementMode {
    @SerializedName(value = "audit", alternate = ["AUDIT"])
    AUDIT,

    @SerializedName(value = "enforce", alternate = ["ENFORCE"])
    ENFORCE,
}

enum class StaleMode {
    @SerializedName(value = "allow-cached", alternate = ["ALLOW_CACHED"])
    ALLOW_CACHED,

    @SerializedName(value = "fail-closed", alternate = ["FAIL_CLOSED"])
    FAIL_CLOSED,
}

data class EscalationPolicy(
    val allowed: Boolean = false,
    val approverRoles: List<String> = emptyList(),
    val requireReason: Boolean = true,
    val allowSelfEscalation: Boolean = false,
    val maxZoneTtlSec: Int = 300,
)

data class PermissionSpec(
    val key: String = "",
    val category: String = "General",
    val label: String = "",
    val defaultOnStale: StaleMode = StaleMode.ALLOW_CACHED,
    val defaultOnDenied: DeniedMode = DeniedMode.DISABLE,
    val escalation: EscalationPolicy = EscalationPolicy(),
)

data class RoleGrant(
    val id: String = "",
    val role: String = "",
    val permission: String = "",
    val scope: String = "*",
    val effect: PolicyEffect = PolicyEffect.ALLOW,
    val onDenied: DeniedMode? = null,
    val source: String = "default",
)

data class UserOverride(
    val id: String = "",
    val userEmail: String = "",
    val userName: String = "",
    val permission: String = "",
    val scope: String = "*",
    val effect: PolicyEffect = PolicyEffect.ALLOW,
    val onDenied: DeniedMode? = null,
    val reason: String = "",
)

data class TargetMatch(
    val project: String = "*",
    val viewPattern: String = "*",
    val componentTypes: List<String> = emptyList(),
    val namePattern: String? = null,
    val excludeNames: List<String> = emptyList(),
    val styleClass: String? = null,
)

data class TargetBinding(
    val id: String = "",
    val tier: Int = 2,
    val enabled: Boolean = true,
    val enforcement: EnforcementMode = EnforcementMode.AUDIT,
    val match: TargetMatch = TargetMatch(),
    val scopeExpr: String? = null,
    val permission: String = "",
    val onDenied: DeniedMode = DeniedMode.DISABLE,
    val priority: Int = 100,
)

data class PolicySnapshot(
    val schemaVersion: String = "1.0",
    val version: String = "empty",
    val generatedAt: String = "",
    val roleHierarchy: Map<String, List<String>> = emptyMap(),
    val roleAliases: Map<String, String> = emptyMap(),
    val permissions: List<PermissionSpec> = emptyList(),
    val roleGrants: List<RoleGrant> = emptyList(),
    val userOverrides: List<UserOverride> = emptyList(),
    val targetBindings: List<TargetBinding> = emptyList(),
) {
    fun toJson(): String = GSON.toJson(this)

    fun toJsonObject(): JsonObject = GSON.toJsonTree(this).asJsonObject

    companion object {
        val GSON: Gson = GsonBuilder().serializeNulls().create()

        fun fromJson(json: String): PolicySnapshot =
            GSON.fromJson(json, PolicySnapshot::class.java) ?: PolicySnapshot()
    }
}

data class PolicySubject(
    val userName: String = "",
    val email: String = "",
    val roles: List<String> = emptyList(),
    val securityLevels: List<String> = emptyList(),
    val sessionId: String = "",
    val authenticated: Boolean = false,
)

data class TraceStep(
    val layer: String,
    val matched: Boolean,
    val effect: String,
    val detail: String,
)

data class PolicyDecision(
    val allowed: Boolean,
    val permission: String,
    val scope: String,
    val onDenied: DeniedMode,
    val canEscalate: Boolean,
    val approverRoles: List<String>,
    val requireReason: Boolean,
    val maxZoneTtlSec: Int,
    val reason: String,
    val matchedRuleId: String? = null,
    val source: String = "default-deny",
    val overrideBy: String? = null,
    val overrideTokenId: String? = null,
    val overrideExpiresAtMs: Long? = null,
    val trace: List<TraceStep> = emptyList(),
) {
    fun toJsonObject(): JsonObject = PolicySnapshot.GSON.toJsonTree(this).asJsonObject
}

data class OverrideToken(
    val tokenId: String,
    val sessionId: String,
    val requester: String,
    val approver: String,
    val permission: String,
    val scope: String,
    val reason: String,
    val singleUse: Boolean,
    val expiresAtEpochMs: Long,
    @Volatile var consumed: Boolean = false,
) {
    fun isActive(nowMs: Long): Boolean = !consumed && (expiresAtEpochMs <= 0L || nowMs < expiresAtEpochMs)
}

data class RbacAuditEvent(
    val id: String,
    val timestampEpochMs: Long,
    val kind: String, // "ESCALATION_GRANTED", "ESCALATION_DENIED", "TIER2_AUDIT_HIT", "REQUIRE_DENIED", "POLICY_MUTATION"
    val requester: String,
    val approver: String = "",
    val permission: String = "",
    val scope: String = "*",
    val viewPath: String = "",
    val componentName: String = "",
    val enforcement: String = "enforce",
    val allowed: Boolean = false,
    val reason: String = "",
    val detail: String = "",
)
