package io.forgeui.rbac.gateway

import io.forgeui.rbac.common.PolicyEffect
import io.forgeui.rbac.common.PolicySubject
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.python.core.PyDictionary
import org.python.core.PyList
import org.python.core.PyString
import java.nio.file.Path

class RbacPolicyManagerTest {

    @Test
    fun `badge escalation verifies supervisor, consumes single-use token on require, and logs audit events`(@TempDir tmpDir: Path) {
        val cachePath = tmpDir.resolve("cache.json")
        val mgr = RbacPolicyManager(diskCachePath = cachePath)

        val operator = PolicySubject(
            userName = "op1",
            email = "op1@plant01.local",
            roles = listOf("ops-operator"),
            sessionId = "sess-42",
            authenticated = true,
        )

        // Operator cannot tune PID loops directly
        assertThatThrownBy { mgr.require(operator, "equipment.pid.tune", "SITE01/AREA_A/TK_101") }
            .isInstanceOf(PermissionDeniedException::class.java)

        // Supervisor taps badge SUP-1001 for a single-use escalation
        val (token, msg) = mgr.verifyAndGrantEscalation(
            requester = operator,
            authMode = "badge",
            badgePayload = "SUP-1001",
            permission = "equipment.pid.tune",
            scope = "SITE01/AREA_A/TK_101",
            reason = "Emergency thermal ramp adjustment",
            zoneUnlock = false,
        )
        assertThat(token).`as`(msg).isNotNull()
        assertThat(token!!.singleUse).isTrue()

        // First require() succeeds and consumes single-use token
        val decision = mgr.require(operator, "equipment.pid.tune", "SITE01/AREA_A/TK_101")
        assertThat(decision.allowed).isTrue()
        assertThat(decision.overrideBy).isEqualTo("m.supervisor@plant01.local")

        // Second require() fails because single-use token was consumed
        assertThatThrownBy { mgr.require(operator, "equipment.pid.tune", "SITE01/AREA_A/TK_101") }
            .isInstanceOf(PermissionDeniedException::class.java)

        // Audit trail captured both the denial and escalation grant
        val kinds = mgr.recentAuditEvents(20).map { it.kind }
        assertThat(kinds).contains("REQUIRE_DENIED", "ESCALATION_GRANTED")
    }

    @Test
    fun `live role override persists to disk cache and updates script module immediately`(@TempDir tmpDir: Path) {
        val cachePath = tmpDir.resolve("cache.json")
        val mgr = RbacPolicyManager(diskCachePath = cachePath)
        val script = RbacScriptModule { mgr }

        val subjectDict = PyDictionary().apply {
            this[PyString("email")] = PyString("op2@plant01.local")
            this[PyString("roles")] = PyList(listOf(PyString("ops-operator")))
        }

        // Initially denied on AREA_B
        assertThat(script.can(arrayOf(subjectDict, PyString("equipment.control"), PyString("SITE01/AREA_B/TK_201")), emptyArray()))
            .isFalse()

        // Apply live role override
        mgr.setRoleOverride("ops-operator", "equipment.control", "SITE01/AREA_B/*", PolicyEffect.ALLOW, actor = "admin")
        assertThat(cachePath).exists()

        // Immediately allowed without re-login
        assertThat(script.can(arrayOf(subjectDict, PyString("equipment.control"), PyString("SITE01/AREA_B/TK_201")), emptyArray()))
            .isTrue()

        // Fresh manager restores from disk cache cleanly
        val restored = RbacPolicyManager(diskCachePath = cachePath)
        val decision = restored.evaluate(
            PolicySubject(email = "op2@plant01.local", roles = listOf("ops-operator"), authenticated = true),
            "equipment.control",
            "SITE01/AREA_B/TK_201",
        )
        assertThat(decision.allowed).isTrue()
    }
}
