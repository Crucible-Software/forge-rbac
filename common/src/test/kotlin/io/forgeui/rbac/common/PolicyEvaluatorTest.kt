package io.forgeui.rbac.common

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PolicyEvaluatorTest {

    private fun sampleSnapshot(): PolicySnapshot = PolicySnapshot(
        version = "test-1",
        roleHierarchy = mapOf(
            "admin" to listOf("controls-eng", "ops-supervisor"),
            "ops-supervisor" to listOf("ops-shiftlead"),
            "ops-shiftlead" to listOf("ops-operator"),
        ),
        roleAliases = mapOf(
            "operations.supervisor" to "ops-supervisor",
            "it.admin" to "admin",
        ),
        permissions = listOf(
            PermissionSpec(
                key = "equipment.control",
                defaultOnStale = StaleMode.ALLOW_CACHED,
                defaultOnDenied = DeniedMode.READONLY,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("ops-supervisor", "controls-eng"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 300,
                ),
            ),
            PermissionSpec(
                key = "equipment.pid.tune",
                defaultOnStale = StaleMode.FAIL_CLOSED,
                defaultOnDenied = DeniedMode.ESCALATE,
                escalation = EscalationPolicy(
                    allowed = true,
                    approverRoles = listOf("ops-supervisor", "controls-eng"),
                    requireReason = true,
                    allowSelfEscalation = false,
                    maxZoneTtlSec = 300,
                ),
            ),
        ),
        roleGrants = listOf(
            RoleGrant("rg-1", "ops-operator", "equipment.control", "SITE01/AREA_A/*", PolicyEffect.ALLOW),
            RoleGrant("rg-2", "ops-supervisor", "equipment.pid.tune", "SITE01/*", PolicyEffect.ALLOW),
            RoleGrant("rg-deny-area-b", "ops-operator", "equipment.control", "SITE01/AREA_A/RESTRICTED/*", PolicyEffect.DENY),
        ),
        userOverrides = listOf(
            UserOverride("uo-allow", "backup@plant01.local", "backup", "equipment.pid.tune", "SITE01/AREA_A/TK_101", PolicyEffect.ALLOW, reason = "Certified backup"),
            UserOverride("uo-deny", "suspended@plant01.local", "suspended", "equipment.control", "*", PolicyEffect.DENY, reason = "Training expired"),
        ),
        targetBindings = listOf(
            TargetBinding(
                id = "tb-1",
                tier = 2,
                enabled = true,
                enforcement = EnforcementMode.AUDIT,
                match = TargetMatch(
                    project = "SCADA",
                    viewPattern = "Faceplates/PID_*",
                    componentTypes = listOf("ia.input.*"),
                    excludeNames = listOf("CloseBtn"),
                ),
                scopeExpr = "view.params.tagPath",
                permission = "equipment.pid.tune",
                onDenied = DeniedMode.ESCALATE,
                priority = 10,
            ),
        ),
    )

    @Test
    fun `strips Ignition tag provider prefix and matches ISA-95 scopes accurately`() {
        assertThat(PolicyEvaluator.normalizeScope("[default]SITE01/AREA_A/TK_101/")).isEqualTo("SITE01/AREA_A/TK_101")
        assertThat(PolicyEvaluator.scopeMatches("SITE01/AREA_A/*", "[Plant01]SITE01/AREA_A/TK_101")).isGreaterThan(0)
        assertThat(PolicyEvaluator.scopeMatches("SITE01/AREA_A/*", "SITE01/AREA_B/TK_201")).isEqualTo(-1)
    }

    @Test
    fun `normalizes legacy role aliases and expands role hierarchy transitively`() {
        val snap = sampleSnapshot()
        val legacySupervisor = PolicySubject(
            userName = "sup1",
            email = "sup1@plant01.local",
            roles = listOf("operations.supervisor"),
            authenticated = true,
        )
        val expanded = PolicyEvaluator.expandRoles(legacySupervisor, snap)
        assertThat(expanded).contains("ops-supervisor", "ops-shiftlead", "ops-operator")

        // Inherits ops-operator equipment.control on SITE01/AREA_A/TK_101
        val ctrl = PolicyEvaluator.evaluate(legacySupervisor, "equipment.control", "[Plant01]SITE01/AREA_A/TK_101", snap)
        assertThat(ctrl.allowed).isTrue()

        // Directly holds equipment.pid.tune on SITE01/AREA_B/TK_201
        val pid = PolicyEvaluator.evaluate(legacySupervisor, "equipment.pid.tune", "SITE01/AREA_B/TK_201", snap)
        assertThat(pid.allowed).isTrue()
    }

    @Test
    fun `enforces 6-step precedence (Token over User Deny over User Allow over Role Deny over Role Allow)`() {
        val snap = sampleSnapshot()
        val suspendedOp = PolicySubject(
            userName = "suspended",
            email = "suspended@plant01.local",
            roles = listOf("ops-operator"),
            sessionId = "s1",
            authenticated = true,
        )
        // User explicit DENY overrides role ALLOW
        val denied = PolicyEvaluator.evaluate(suspendedOp, "equipment.control", "SITE01/AREA_A/TK_101", snap)
        assertThat(denied.allowed).isFalse()
        assertThat(denied.source).isEqualTo("user-override-deny")

        // Active escalation token overrides denial
        val token = OverrideToken(
            tokenId = "ovr-1",
            sessionId = "s1",
            requester = "suspended@plant01.local",
            approver = "sup@plant01.local",
            permission = "equipment.control",
            scope = "SITE01/AREA_A/*",
            reason = "Supervised check",
            singleUse = false,
            expiresAtEpochMs = System.currentTimeMillis() + 60_000,
        )
        val escalated = PolicyEvaluator.evaluate(suspendedOp, "equipment.control", "SITE01/AREA_A/TK_101", snap, listOf(token))
        assertThat(escalated.allowed).isTrue()
        assertThat(escalated.source).isEqualTo("escalation")
        assertThat(escalated.overrideBy).isEqualTo("sup@plant01.local")

        // Per-user ALLOW grants permission outside role
        val backupOp = PolicySubject(
            userName = "backup",
            email = "backup@plant01.local",
            roles = listOf("ops-operator"),
            authenticated = true,
        )
        assertThat(PolicyEvaluator.evaluate(backupOp, "equipment.pid.tune", "SITE01/AREA_A/TK_101", snap).allowed).isTrue()
        assertThat(PolicyEvaluator.evaluate(backupOp, "equipment.pid.tune", "SITE01/AREA_A/TK_102", snap).allowed).isFalse()
    }

    @Test
    fun `respects fail-closed vs allow-cached on stale snapshots`() {
        val snap = sampleSnapshot()
        val sup = PolicySubject(roles = listOf("ops-supervisor"), authenticated = true)
        assertThat(PolicyEvaluator.evaluate(sup, "equipment.control", "SITE01/AREA_A/TK_101", snap, isStale = true).allowed).isTrue()
        val stalePid = PolicyEvaluator.evaluate(sup, "equipment.pid.tune", "SITE01/AREA_A/TK_101", snap, isStale = true)
        assertThat(stalePid.allowed).isFalse()
        assertThat(stalePid.source).isEqualTo("stale-fail-closed")
    }

    @Test
    fun `matches Tier-2 target bindings with globs and exclusions`() {
        val snap = sampleSnapshot()
        val matched = PolicyEvaluator.matchTargetBindings(
            project = "SCADA",
            viewPath = "Faceplates/PID_Cooker",
            componentType = "ia.input.numeric-entry-field",
            componentName = "SetpointInput",
            styleClasses = emptyList(),
            snapshot = snap,
        )
        assertThat(matched).hasSize(1)
        assertThat(matched[0].enforcement).isEqualTo(EnforcementMode.AUDIT)

        val excluded = PolicyEvaluator.matchTargetBindings(
            project = "SCADA",
            viewPath = "Faceplates/PID_Cooker",
            componentType = "ia.input.button",
            componentName = "CloseBtn",
            styleClasses = emptyList(),
            snapshot = snap,
        )
        assertThat(excluded).isEmpty()
    }

    @Test
    fun `all 3 Forge RBAC Perspective components load valid schemas, icons, and resources`() {
        assertThat(RbacComponents.ALL).hasSize(3)
        RbacComponents.ALL.forEach { spec ->
            val desc = spec.descriptor
            assertThat(desc.id()).isEqualTo(spec.id)
            assertThat(desc.schema()).isNotNull()
            assertThat(spec.icon).isNotNull()
            assertThat(desc.browserResources().map { it.path }).contains(
                "/res/forge-rbac/forge-rbac.js",
                "/res/forge-rbac/forge-rbac.css",
            )
        }
    }
}
