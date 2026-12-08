package io.forgeui.rbac.gateway

import com.inductiveautomation.ignition.common.TypeUtilities
import com.inductiveautomation.ignition.common.expressions.Expression
import com.inductiveautomation.ignition.common.expressions.ExpressionFunctionManager
import com.inductiveautomation.ignition.common.expressions.functions.AbstractFunction
import com.inductiveautomation.ignition.common.model.values.BasicQualifiedValue
import com.inductiveautomation.ignition.common.model.values.QualifiedValue
import io.forgeui.rbac.common.PolicyDecision
import io.forgeui.rbac.common.PolicySubject

/**
 * Registers Ignition Expression Functions:
 * - `rbacCan(permission, [scope], [rolesOrEmail])` -> Boolean
 * - `rbacReason(permission, [scope], [rolesOrEmail])` -> String
 * - `rbacMode(permission, [scope], [rolesOrEmail])` -> String ("allow" | "hide" | "disable" | "readonly" | "escalate")
 */
object RbacExpressionFunctions {
    private const val CATEGORY = "Forge RBAC"

    fun register(manager: ExpressionFunctionManager) {
        manager.addFunction("rbacCan", CATEGORY, RbacCanFunction())
        manager.addFunction("rbacReason", CATEGORY, RbacReasonFunction())
        manager.addFunction("rbacMode", CATEGORY, RbacModeFunction())
    }

    internal fun evaluateArgs(expressions: Array<Expression>): PolicyDecision {
        val perm = if (expressions.isNotEmpty()) {
            TypeUtilities.toString(expressions[0].execute().value) ?: ""
        } else {
            ""
        }
        val scope = if (expressions.size >= 2) {
            TypeUtilities.toString(expressions[1].execute().value) ?: "*"
        } else {
            "*"
        }
        val subject = if (expressions.size >= 3) {
            parseSubjectArg(expressions[2].execute().value)
        } else {
            PolicySubject(authenticated = false)
        }
        return RbacPolicyManager.instance.evaluate(subject, perm, scope)
    }

    private fun parseSubjectArg(raw: Any?): PolicySubject {
        if (raw == null) return PolicySubject(authenticated = false)
        if (raw is Map<*, *>) {
            val roles = when (val r = raw["roles"]) {
                is Iterable<*> -> r.mapNotNull { it?.toString()?.trim() }.filter { it.isNotEmpty() }
                is Array<*> -> r.mapNotNull { it?.toString()?.trim() }.filter { it.isNotEmpty() }
                is String -> r.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                else -> emptyList()
            }
            val email = raw["email"]?.toString()?.trim() ?: ""
            val userName = raw["userName"]?.toString()?.trim() ?: ""
            val sessionId = raw["sessionId"]?.toString()?.trim() ?: ""
            val auth = (raw["authenticated"] as? Boolean) ?: (roles.isNotEmpty() || email.isNotEmpty() || userName.isNotEmpty())
            return PolicySubject(
                userName = userName,
                email = email,
                roles = roles,
                sessionId = sessionId,
                authenticated = auth,
            )
        }
        if (raw is Iterable<*>) {
            val roles = raw.mapNotNull { it?.toString()?.trim() }.filter { it.isNotEmpty() }
            return PolicySubject(roles = roles, authenticated = roles.isNotEmpty())
        }
        if (raw is Array<*>) {
            val roles = raw.mapNotNull { it?.toString()?.trim() }.filter { it.isNotEmpty() }
            return PolicySubject(roles = roles, authenticated = roles.isNotEmpty())
        }
        val text = raw.toString().trim()
        if (text.isEmpty()) return PolicySubject(authenticated = false)
        return if (text.contains("@")) {
            PolicySubject(email = text, authenticated = true)
        } else {
            val roles = text.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            PolicySubject(roles = roles, authenticated = roles.isNotEmpty())
        }
    }

    private class RbacCanFunction : AbstractFunction() {
        override fun getType(): Class<*> = Boolean::class.javaObjectType
        override fun getFunctionDisplayName(): String = "rbacCan"
        override fun getArgDocString(): String = "permission[, scope[, rolesOrSubject]]"
        override fun validateNumArgs(num: Int): Boolean = num in 1..3
        override fun execute(expressions: Array<Expression>): QualifiedValue =
            BasicQualifiedValue(evaluateArgs(expressions).allowed)
    }

    private class RbacReasonFunction : AbstractFunction() {
        override fun getType(): Class<*> = String::class.java
        override fun getFunctionDisplayName(): String = "rbacReason"
        override fun getArgDocString(): String = "permission[, scope[, rolesOrSubject]]"
        override fun validateNumArgs(num: Int): Boolean = num in 1..3
        override fun execute(expressions: Array<Expression>): QualifiedValue {
            val d = evaluateArgs(expressions)
            return BasicQualifiedValue(if (d.allowed) "" else d.reason)
        }
    }

    private class RbacModeFunction : AbstractFunction() {
        override fun getType(): Class<*> = String::class.java
        override fun getFunctionDisplayName(): String = "rbacMode"
        override fun getArgDocString(): String = "permission[, scope[, rolesOrSubject]]"
        override fun validateNumArgs(num: Int): Boolean = num in 1..3
        override fun execute(expressions: Array<Expression>): QualifiedValue {
            val d = evaluateArgs(expressions)
            return BasicQualifiedValue(if (d.allowed) "allow" else d.onDenied.name.lowercase())
        }
    }
}
