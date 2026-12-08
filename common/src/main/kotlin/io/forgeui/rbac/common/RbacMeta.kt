package io.forgeui.rbac.common

import com.inductiveautomation.perspective.common.api.BrowserResource

object RbacMeta {
    const val MODULE_ID = "io.forgeui.rbac"
    const val MOUNT_ALIAS = "forge-rbac"
    const val PALETTE_CATEGORY = "Forge RBAC"

    fun browserResources(): Set<BrowserResource> = linkedSetOf(
        BrowserResource(
            "$MODULE_ID:forge-rbac-js",
            "/res/$MOUNT_ALIAS/forge-rbac.js",
            BrowserResource.ResourceType.JS,
        ),
        BrowserResource(
            "$MODULE_ID:forge-rbac-css",
            "/res/$MOUNT_ALIAS/forge-rbac.css",
            BrowserResource.ResourceType.CSS,
        ),
    )
}
