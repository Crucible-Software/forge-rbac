package io.forgeui.rbac.gateway

import io.forgeui.rbac.common.*
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

interface PolicyProvider {
    val name: String
    fun fetch(currentVersion: String?): PolicySnapshot?
}

/**
 * Loads a PolicySnapshot JSON file from disk (supports hot-reload on file modification).
 */
class FilePolicyProvider(private val path: Path) : PolicyProvider {
    override val name: String = "file:${path.fileName}"
    private val logger = LoggerFactory.getLogger(FilePolicyProvider::class.java)
    @Volatile private var lastModifiedMs: Long = -1L

    override fun fetch(currentVersion: String?): PolicySnapshot? {
        if (!Files.exists(path)) return null
        return try {
            val mtime = Files.getLastModifiedTime(path).toMillis()
            if (currentVersion != null && mtime == lastModifiedMs) return null
            val raw = Files.readString(path)
            val parsed = PolicySnapshot.fromJson(raw)
            lastModifiedMs = mtime
            parsed
        } catch (ex: Exception) {
            logger.warn("Failed reading policy file {}: {}", path, ex.message)
            null
        }
    }
}

/**
 * Fetches a normalized PolicySnapshot v1 over HTTP(S) from any external MES, REST, or OPA gateway
 * using conditional ETag / `ifVersion` polling so unchanged snapshots return 304 Not Modified.
 */
class HttpSnapshotPolicyProvider(
    private val endpointUrl: String,
    private val authHeaderName: String = "Authorization",
    private val authHeaderValue: String = "",
    private val timeoutMs: Long = 5000L,
) : PolicyProvider {
    override val name: String = "http:$endpointUrl"
    private val logger = LoggerFactory.getLogger(HttpSnapshotPolicyProvider::class.java)
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofMillis(timeoutMs))
        .build()

    override fun fetch(currentVersion: String?): PolicySnapshot? {
        if (endpointUrl.isBlank()) return null
        return try {
            val sep = if (endpointUrl.contains("?")) "&" else "?"
            val uri = if (!currentVersion.isNullOrBlank()) {
                URI.create("${endpointUrl}${sep}ifVersion=${java.net.URLEncoder.encode(currentVersion, "UTF-8")}")
            } else {
                URI.create(endpointUrl)
            }
            val reqBuilder = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(Duration.ofMillis(timeoutMs))
                .header("Accept", "application/json")
            if (!currentVersion.isNullOrBlank()) {
                reqBuilder.header("If-None-Match", currentVersion)
            }
            if (authHeaderName.isNotBlank() && authHeaderValue.isNotBlank()) {
                reqBuilder.header(authHeaderName, authHeaderValue)
            }
            val resp = client.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString())
            when (resp.statusCode()) {
                304 -> null
                in 200..299 -> PolicySnapshot.fromJson(resp.body())
                else -> {
                    logger.warn("Policy HTTP provider {} returned status {}", endpointUrl, resp.statusCode())
                    null
                }
            }
        } catch (ex: Exception) {
            logger.warn("Policy HTTP provider {} failed: {}", endpointUrl, ex.message)
            null
        }
    }
}

/**
 * Built-in vendor-neutral industrial starter policy so a fresh Ignition installation or showcase
 * has an immediately usable role hierarchy, ISA-95 scoped grants, and escalation rules.
 */
object DefaultStarterPolicy {
    fun build(): PolicySnapshot = PolicySnapshot(
        schemaVersion = "1.0",
        version = "starter-1",
        generatedAt = Instant.now().toString(),
        roleHierarchy = mapOf(
            "admin" to listOf("controls-eng", "ops-leadership", "qa-lead"),
            "ops-leadership" to listOf("ops-supervisor"),
            "ops-supervisor" to listOf("ops-shiftlead"),
            "ops-shiftlead" to listOf("ops-operator"),
            "maintenance-lead" to listOf("maintenance-tech"),
        ),
        roleAliases = mapOf(
            "Administrator" to "admin",
            "it.admin" to "admin",
            "controls.eng" to "controls-eng",
            "operations.supervisor" to "ops-supervisor",
            "operations.operator" to "ops-operator",
        ),
        permissions = listOf(
            PermissionSpec(
                key = "equipment.view",
                category = "Equipment",
                label = "View Equipment Faceplates",
                defaultOnStale = StaleMode.ALLOW_CACHED,
                defaultOnDenied = DeniedMode.HIDE,
            ),
            PermissionSpec(
                key = "equipment.control",
                category = "Equipment",
                label = "Operate Valves, Pumps & Motors",
                defaultOnStale = StaleMode.ALLOW_CACHED,
                defaultOnDenied = DeniedMode.READONLY,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("ops-shiftlead", "ops-supervisor", "controls-eng", "admin"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 300,
                ),
            ),
            PermissionSpec(
                key = "equipment.pid.tune",
                category = "Equipment",
                label = "Tune PID Loops & Setpoints",
                defaultOnStale = StaleMode.FAIL_CLOSED,
                defaultOnDenied = DeniedMode.ESCALATE,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("ops-supervisor", "controls-eng", "admin"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 300,
                ),
            ),
            PermissionSpec(
                key = "inventory.lot.quarantine",
                category = "Inventory",
                label = "Quarantine & Disposition Lots",
                defaultOnStale = StaleMode.FAIL_CLOSED,
                defaultOnDenied = DeniedMode.ESCALATE,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("qa-lead", "ops-supervisor", "admin"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 0,
                ),
            ),
            PermissionSpec(
                key = "batch.abort",
                category = "Batch",
                label = "Abort Active Production Batch",
                defaultOnStale = StaleMode.FAIL_CLOSED,
                defaultOnDenied = DeniedMode.ESCALATE,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("ops-supervisor", "admin"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 0,
                ),
            ),
            PermissionSpec(
                key = "rbac.matrix.admin",
                category = "Administration",
                label = "Manage RBAC Matrix & View Bindings",
                defaultOnStale = StaleMode.FAIL_CLOSED,
                defaultOnDenied = DeniedMode.HIDE,
            ),
        ),
        roleGrants = listOf(
            RoleGrant("rg-view-all", "ops-operator", "equipment.view", "*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-ctrl-area-a", "ops-operator", "equipment.control", "SITE01/AREA_A/*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-ctrl-all", "ops-shiftlead", "equipment.control", "SITE01/*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-pid-sup", "ops-supervisor", "equipment.pid.tune", "SITE01/*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-pid-ctrl", "controls-eng", "equipment.pid.tune", "*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-lot-qa", "qa-lead", "inventory.lot.quarantine", "*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-batch-sup", "ops-supervisor", "batch.abort", "SITE01/*", PolicyEffect.ALLOW, source = "default"),
            RoleGrant("rg-admin-all", "admin", "*", "*", PolicyEffect.ALLOW, source = "default"),
        ),
        userOverrides = listOf(
            UserOverride(
                id = "uo-demo-1",
                userEmail = "j.patel@plant01.local",
                userName = "jpatel",
                permission = "equipment.pid.tune",
                scope = "SITE01/AREA_A/TK_101",
                effect = PolicyEffect.ALLOW,
                reason = "Certified Area A thermal loop backup",
            ),
        ),
        targetBindings = listOf(
            TargetBinding(
                id = "tb-legacy-pid-audit",
                tier = 2,
                enabled = true,
                enforcement = EnforcementMode.AUDIT,
                match = TargetMatch(
                    project = "*",
                    viewPattern = "Faceplates/PID_*",
                    componentTypes = listOf("ia.input.*"),
                    excludeNames = listOf("Close*", "Cancel*"),
                ),
                scopeExpr = "view.params.assetPath",
                permission = "equipment.pid.tune",
                onDenied = DeniedMode.ESCALATE,
                priority = 10,
            ),
        ),
    )
}
