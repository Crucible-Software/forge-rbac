package io.forgeui.rbac.gateway

import com.inductiveautomation.ignition.common.gson.JsonArray
import com.inductiveautomation.ignition.common.gson.JsonElement
import com.inductiveautomation.ignition.common.gson.JsonObject
import com.inductiveautomation.ignition.common.gson.JsonPrimitive
import com.inductiveautomation.ignition.common.script.builtin.KeywordArgs
import io.forgeui.rbac.common.*
import org.python.core.*

/**
 * Exposes `system.forge.rbac.*` in Ignition Jython (Gateway & Designer scopes).
 * Shares the exact same RbacPolicyManager cache, override token store, and audit log as Perspective.
 */
@Suppress("unused")
class RbacScriptModule(
    private val managerProvider: () -> RbacPolicyManager = { RbacPolicyManager.instance },
) {

    @KeywordArgs(
        names = ["subject", "permission", "scope"],
        types = [PyObject::class, String::class, String::class],
    )
    fun can(args: Array<PyObject>, keywords: Array<String>): Boolean {
        val p = PyArgs(args, keywords)
        val subject = extractSubject(p.obj("subject", 0))
        val permission = p.requireString("permission", 1)
        val scope = p.stringOrDefault("scope", 2, "*")
        return managerProvider().evaluate(subject, permission, scope).allowed
    }

    @KeywordArgs(
        names = ["subject", "permission", "scope", "audit"],
        types = [PyObject::class, String::class, String::class, Boolean::class],
    )
    fun require(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val subject = extractSubject(p.obj("subject", 0))
        val permission = p.requireString("permission", 1)
        val scope = p.stringOrDefault("scope", 2, "*")
        val audit = p.boolOrDefault("audit", 3, true)
        val decision = managerProvider().require(subject, permission, scope, audit)
        return gsonToPy(decision.toJsonObject())
    }

    @KeywordArgs(
        names = ["subject", "permission", "scope"],
        types = [PyObject::class, String::class, String::class],
    )
    fun explain(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val subject = extractSubject(p.obj("subject", 0))
        val permission = p.requireString("permission", 1)
        val scope = p.stringOrDefault("scope", 2, "*")
        val decision = managerProvider().evaluate(subject, permission, scope)
        return gsonToPy(decision.toJsonObject())
    }

    fun snapshot(): PyObject = gsonToPy(managerProvider().currentSnapshot().toJsonObject())

    fun reload(): PyObject = gsonToPy(managerProvider().reload().toJsonObject())

    @KeywordArgs(names = ["json"], types = [String::class])
    fun loadPolicyJson(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val snap = managerProvider().loadSnapshotJson(p.requireString("json", 0))
        return gsonToPy(snap.toJsonObject())
    }

    @KeywordArgs(
        names = ["sessionId", "requester", "approver", "permission", "scope", "reason", "ttlSeconds"],
        types = [String::class, String::class, String::class, String::class, String::class, String::class, Int::class],
    )
    fun grantOverride(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val token = managerProvider().grantOverride(
            sessionId = p.requireString("sessionId", 0),
            requester = p.requireString("requester", 1),
            approver = p.requireString("approver", 2),
            permission = p.requireString("permission", 3),
            scope = p.stringOrDefault("scope", 4, "*"),
            reason = p.stringOrDefault("reason", 5, ""),
            ttlSeconds = p.intOrDefault("ttlSeconds", 6, 0),
        )
        return gsonToPy(PolicySnapshot.GSON.toJsonTree(token))
    }

    @KeywordArgs(names = ["sessionId"], types = [String::class])
    fun revokeOverrides(args: Array<PyObject>, keywords: Array<String>) {
        val p = PyArgs(args, keywords)
        managerProvider().revokeOverrides(p.requireString("sessionId", 0))
    }

    @KeywordArgs(
        names = ["role", "permission", "scope", "effect", "actor"],
        types = [String::class, String::class, String::class, String::class, String::class],
    )
    fun setRoleOverride(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val effect = if (p.stringOrDefault("effect", 3, "allow").equals("deny", ignoreCase = true)) {
            PolicyEffect.DENY
        } else {
            PolicyEffect.ALLOW
        }
        val snap = managerProvider().setRoleOverride(
            role = p.requireString("role", 0),
            permission = p.requireString("permission", 1),
            scope = p.stringOrDefault("scope", 2, "*"),
            effect = effect,
            actor = p.stringOrDefault("actor", 4, "admin"),
        )
        return gsonToPy(snap.toJsonObject())
    }

    @KeywordArgs(
        names = ["userEmail", "permission", "scope", "effect", "reason", "actor"],
        types = [String::class, String::class, String::class, String::class, String::class, String::class],
    )
    fun setUserOverride(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val effect = if (p.stringOrDefault("effect", 3, "allow").equals("deny", ignoreCase = true)) {
            PolicyEffect.DENY
        } else {
            PolicyEffect.ALLOW
        }
        val snap = managerProvider().setUserOverride(
            userEmail = p.requireString("userEmail", 0),
            permission = p.requireString("permission", 1),
            scope = p.stringOrDefault("scope", 2, "*"),
            effect = effect,
            reason = p.stringOrDefault("reason", 4, ""),
            actor = p.stringOrDefault("actor", 5, "admin"),
        )
        return gsonToPy(snap.toJsonObject())
    }

    @KeywordArgs(names = ["limit"], types = [Int::class])
    fun auditLog(args: Array<PyObject>, keywords: Array<String>): PyObject {
        val p = PyArgs(args, keywords)
        val events = managerProvider().recentAuditEvents(p.intOrDefault("limit", 0, 100))
        return gsonToPy(PolicySnapshot.GSON.toJsonTree(events))
    }

    companion object {
        fun extractSubject(raw: PyObject?): PolicySubject {
            if (raw == null || raw === Py.None) return PolicySubject(authenticated = false)
            // 1. Plain Python dict: {"email": ..., "userName": ..., "roles": [...], "sessionId": ..., "authenticated": ...}
            if (raw is PyDictionary) {
                val email = pyStr(raw.get(PyString("email")))
                val userName = pyStr(raw.get(PyString("userName")))
                val sessionId = pyStr(raw.get(PyString("sessionId")))
                val roles = pyStrList(raw.get(PyString("roles")))
                val secLevels = pyStrList(raw.get(PyString("securityLevels")))
                val authObj = raw.get(PyString("authenticated"))
                val authenticated = if (authObj != null && authObj !== Py.None) {
                    authObj.__nonzero__()
                } else {
                    roles.isNotEmpty() || email.isNotEmpty() || userName.isNotEmpty()
                }
                return PolicySubject(userName, email, roles, secLevels, sessionId, authenticated)
            }
            // 2. Perspective session object (session.props.auth.user.*, session.props.id)
            val props = safeAttr(raw, "props") ?: raw
            val auth = safeAttr(props, "auth")
            val user = if (auth != null) safeAttr(auth, "user") else null
            val authenticated = safeAttr(auth, "authenticated")?.__nonzero__() ?: false
            val sessionId = pyStr(safeAttr(props, "id"))
            val email = pyStr(safeAttr(user, "email"))
            val userName = pyStr(safeAttr(user, "userName"))
            val roles = pyStrList(safeAttr(user, "roles"))
            val secLevels = pyStrList(safeAttr(auth, "securityLevels"))
            return PolicySubject(userName, email, roles, secLevels, sessionId, authenticated)
        }

        private fun safeAttr(obj: PyObject?, name: String): PyObject? {
            if (obj == null || obj === Py.None) return null
            return try {
                obj.__findattr__(name)
            } catch (_: Throwable) {
                null
            }
        }

        private fun pyStr(obj: PyObject?): String =
            if (obj == null || obj === Py.None) "" else obj.toString().trim()

        private fun pyStrList(obj: PyObject?): List<String> {
            if (obj == null || obj === Py.None) return emptyList()
            val out = mutableListOf<String>()
            try {
                for (item in obj.asIterable()) {
                    val s = pyStr(item)
                    if (s.isNotEmpty()) out.add(s)
                }
            } catch (_: Throwable) {
                // ignore non-iterable
            }
            return out
        }

        fun gsonToPy(el: JsonElement?): PyObject = when {
            el == null || el.isJsonNull -> Py.None
            el.isJsonPrimitive -> {
                val p = el.asJsonPrimitive
                when {
                    p.isBoolean -> if (p.asBoolean) Py.True else Py.False
                    p.isNumber -> {
                        val d = p.asDouble
                        if (d == Math.floor(d) && !d.isInfinite() && d >= Int.MIN_VALUE && d <= Int.MAX_VALUE) {
                            PyInteger(p.asInt)
                        } else {
                            PyFloat(d)
                        }
                    }
                    else -> PyString(p.asString)
                }
            }
            el.isJsonArray -> PyList(el.asJsonArray.map(::gsonToPy))
            el.isJsonObject -> {
                val dict = PyDictionary()
                el.asJsonObject.entrySet().forEach { (k, v) -> dict[PyString(k)] = gsonToPy(v) }
                dict
            }
            else -> Py.None
        }
    }
}

internal class PyArgs(args: Array<PyObject>, keywords: Array<String>) {
    private val positionalCount = args.size - keywords.size
    private val positional = args.take(positionalCount)
    private val named = keywords.indices.associate { idx -> keywords[idx] to args[positionalCount + idx] }

    fun obj(name: String, pos: Int): PyObject? =
        named[name] ?: positional.getOrNull(pos)

    fun requireString(name: String, pos: Int): String =
        obj(name, pos)?.takeIf { it !== Py.None }?.toString()
            ?: throw Py.ValueError("Missing required string argument '$name'")

    fun stringOrDefault(name: String, pos: Int, default: String): String =
        obj(name, pos)?.takeIf { it !== Py.None }?.toString() ?: default

    fun intOrDefault(name: String, pos: Int, default: Int): Int =
        obj(name, pos)?.takeIf { it !== Py.None }?.asInt() ?: default

    fun boolOrDefault(name: String, pos: Int, default: Boolean): Boolean =
        obj(name, pos)?.takeIf { it !== Py.None }?.__nonzero__() ?: default
}
