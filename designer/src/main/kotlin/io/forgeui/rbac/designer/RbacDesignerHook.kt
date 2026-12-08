package io.forgeui.rbac.designer

import com.inductiveautomation.ignition.common.licensing.LicenseState
import com.inductiveautomation.ignition.designer.model.AbstractDesignerModuleHook
import com.inductiveautomation.ignition.designer.model.DesignerContext
import com.inductiveautomation.perspective.designer.api.PerspectiveDesignerInterface
import io.forgeui.rbac.common.RbacComponents
import io.forgeui.rbac.common.RbacMeta
import org.slf4j.LoggerFactory

@Suppress("unused")
class RbacDesignerHook : AbstractDesignerModuleHook() {
    private val logger = LoggerFactory.getLogger(RbacMeta.MODULE_ID)
    private var designerInterface: PerspectiveDesignerInterface? = null

    override fun startup(context: DesignerContext, activationState: LicenseState) {
        val pdi = PerspectiveDesignerInterface.get(context)
        designerInterface = pdi
        RbacComponents.ALL.forEach { spec ->
            pdi.designerComponentRegistry.registerComponent(spec.descriptor)
        }
        logger.info("Registered {} Forge RBAC components in Designer.", RbacComponents.ALL.size)
    }

    override fun shutdown() {
        val pdi = designerInterface ?: return
        RbacComponents.ALL.forEach { spec ->
            pdi.designerComponentRegistry.removeComponent(spec.id)
        }
        logger.info("Removed Forge RBAC components from Designer.")
    }
}
