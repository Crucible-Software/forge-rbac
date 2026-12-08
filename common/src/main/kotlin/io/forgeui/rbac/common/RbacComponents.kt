package io.forgeui.rbac.common

import com.inductiveautomation.ignition.common.gson.JsonObject
import com.inductiveautomation.ignition.common.jsonschema.JsonSchema
import com.inductiveautomation.perspective.common.api.ComponentDescriptor
import com.inductiveautomation.perspective.common.api.ComponentDescriptorImpl
import com.inductiveautomation.perspective.common.api.ComponentEventDescriptor
import java.io.InputStream
import javax.imageio.ImageIO
import javax.swing.Icon
import javax.swing.ImageIcon

data class RbacEventSpec(
    val name: String,
    val description: String,
    val schema: JsonSchema? = null,
)

data class RbacComponentSpec(
    val id: String,
    val iconKey: String,
    val name: String,
    val defaultMetaName: String,
    val description: String,
    val events: List<RbacEventSpec>,
    val isContainer: Boolean = false,
) {
    val schemaPath: String = "/schemas/components/$id/props.json"
    val iconPath: String = "/icons/$iconKey.png"

    val schema: JsonSchema by lazy { loadSchema(schemaPath) }
    val icon: Icon? by lazy { loadIcon(iconPath) }

    val descriptor: ComponentDescriptor by lazy {
        val builder = ComponentDescriptorImpl.ComponentBuilder.newBuilder()
            .setPaletteCategory(RbacMeta.PALETTE_CATEGORY)
            .setId(id)
            .setModuleId(RbacMeta.MODULE_ID)
            .setSchema(schema)
            .setName(name)
            .setDefaultMetaName(defaultMetaName)
            .setResources(RbacMeta.browserResources())
            .addPaletteEntry("", name, description, null, JsonObject())

        if (isContainer) {
            builder.setChildPositionSchema(loadSchema("/schemas/child-position.json"))
        }

        icon?.let { builder.setIcon(it) }

        if (events.isNotEmpty()) {
            builder.setEvents(
                events.map { ComponentEventDescriptor(it.name, it.description, it.schema) },
            )
        }

        builder.build()
    }

    companion object {
        fun loadSchema(resourcePath: String): JsonSchema {
            val cl = RbacComponentSpec::class.java.classLoader
            val stream: InputStream = requireNotNull(cl.getResourceAsStream(resourcePath.removePrefix("/"))) {
                "Missing JSON schema resource: $resourcePath"
            }
            val previous = Thread.currentThread().contextClassLoader
            return try {
                Thread.currentThread().contextClassLoader = cl
                stream.use { JsonSchema.parse(it) }
            } finally {
                Thread.currentThread().contextClassLoader = previous
            }
        }

        fun loadIcon(resourcePath: String): Icon? {
            val cl = RbacComponentSpec::class.java.classLoader
            val stream = cl.getResourceAsStream(resourcePath.removePrefix("/")) ?: return null
            return stream.use { ImageIO.read(it)?.let(::ImageIcon) }
        }
    }
}

object RbacComponents {
    val ZONE = RbacComponentSpec(
        id = "forge.rbac.zone",
        iconKey = "rbac-zone",
        name = "RBAC Zone",
        defaultMetaName = "RbacZone",
        description = "Tier-1 RBAC container shielding nested controls or an embedded View with ISA-95 scope inheritance, View-Only mode, and one-click Supervisor Escalation.",
        events = listOf(
            RbacEventSpec("onDecisionChange", "Fired when the zone's effective authorization state changes."),
            RbacEventSpec("onEscalationGranted", "Fired when a supervisor unlocks the zone via escalation."),
            RbacEventSpec("onEscalationRevoked", "Fired when an active zone override expires or is manually locked."),
        ),
        isContainer = true,
    )

    val GATE = RbacComponentSpec(
        id = "forge.rbac.gate",
        iconKey = "rbac-gate",
        name = "RBAC Gate",
        defaultMetaName = "RbacGate",
        description = "Tier-3 surgical RBAC wrapper for individual Perspective controls or embedded Views supporting hide, disable, readonly, and click-to-escalate modes.",
        events = listOf(
            RbacEventSpec("onAllowedAction", "Fired when an authorized or escalated user activates the gated control."),
            RbacEventSpec("onDeniedAttempt", "Fired when an unauthorized user attempts to activate a denied control."),
        ),
        isContainer = true,
    )

    val ESCALATION_HOST = RbacComponentSpec(
        id = "forge.rbac.escalation-host",
        iconKey = "rbac-escalation",
        name = "Escalation Host",
        defaultMetaName = "RbacEscalationHost",
        description = "Session-level supervisor escalation modal (mount once per session) supporting RFID badge tap, IdP/PIN verification, reason capture, and audit logging.",
        events = listOf(
            RbacEventSpec("onEscalationApproved", "Fired when supervisor verification succeeds and an override token is minted."),
            RbacEventSpec("onEscalationDenied", "Fired when supervisor verification fails or is cancelled."),
        ),
        isContainer = false,
    )

    val ADMIN_MATRIX = RbacComponentSpec(
        id = "forge.rbac.admin-matrix",
        iconKey = "rbac-matrix",
        name = "RBAC Policy Matrix",
        defaultMetaName = "RbacAdminMatrix",
        description = "Turnkey live RBAC admin console: Role x Permission matrix, per-user overrides, Tier-2 Audit/Enforce auto-wrap rule manager, 6-step Access Simulator, and Escalation Audit Feed.",
        events = listOf(
            RbacEventSpec("onRoleGrantChange", "Fired when an admin toggles or removes a Role x Permission grant."),
            RbacEventSpec("onUserOverrideSave", "Fired when an admin creates or updates a per-user Allow/Deny override."),
            RbacEventSpec("onUserOverrideDelete", "Fired when an admin deletes a per-user override."),
            RbacEventSpec("onTargetBindingSave", "Fired when an admin creates, updates, or toggles Audit/Enforce on a Tier-2 target binding."),
            RbacEventSpec("onTargetBindingDelete", "Fired when an admin deletes a Tier-2 target binding."),
            RbacEventSpec("onRefreshRequested", "Fired when an admin clicks Refresh to sync from an external policy source."),
        ),
        isContainer = false,
    )

    val ALL: List<RbacComponentSpec> = listOf(ZONE, GATE, ESCALATION_HOST, ADMIN_MATRIX)
}
