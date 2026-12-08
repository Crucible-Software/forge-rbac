package io.forgeui.rbac.gateway

import com.inductiveautomation.ignition.common.expressions.ExpressionFunctionManager
import com.inductiveautomation.ignition.common.licensing.LicenseState
import com.inductiveautomation.ignition.common.script.ScriptManager
import com.inductiveautomation.ignition.common.script.hints.PropertiesFileDocProvider
import com.inductiveautomation.ignition.gateway.model.AbstractGatewayModuleHook
import com.inductiveautomation.ignition.gateway.model.GatewayContext
import com.inductiveautomation.perspective.gateway.api.PerspectiveContext
import io.forgeui.rbac.common.RbacComponents
import io.forgeui.rbac.common.RbacMeta
import org.slf4j.LoggerFactory
import java.nio.file.Paths
import java.util.Optional
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

@Suppress("unused")
class RbacGatewayHook : AbstractGatewayModuleHook() {

    private val logger = LoggerFactory.getLogger(RbacMeta.MODULE_ID)
    private var perspectiveContext: PerspectiveContext? = null
    private var scheduler: ScheduledExecutorService? = null

    override fun setup(context: GatewayContext) {
        logger.info("Setting up Forge RBAC ({} components)", RbacComponents.ALL.size)

        // Configure disk cache & optional external File/HTTP providers from env / JVM properties
        val dataDir = context.systemManager.dataDir.toPath().resolve("forge-rbac")
        val diskCache = dataDir.resolve("policy-cache.json")
        val mgr = RbacPolicyManager(diskCachePath = diskCache)

        val policyFile = System.getenv("FORGE_RBAC_POLICY_FILE")
            ?: System.getProperty("forge.rbac.policyFile")
        if (!policyFile.isNullOrBlank()) {
            mgr.addProvider(FilePolicyProvider(Paths.get(policyFile)))
            logger.info("Configured Forge RBAC FilePolicyProvider: {}", policyFile)
        }

        val policyUrl = System.getenv("FORGE_RBAC_POLICY_URL")
            ?: System.getProperty("forge.rbac.policyUrl")
        if (!policyUrl.isNullOrBlank()) {
            val authHeader = System.getenv("FORGE_RBAC_AUTH_HEADER") ?: "Authorization"
            val authValue = System.getenv("FORGE_RBAC_AUTH_VALUE") ?: ""
            mgr.addProvider(HttpSnapshotPolicyProvider(policyUrl, authHeader, authValue))
            logger.info("Configured Forge RBAC HttpSnapshotPolicyProvider: {}", policyUrl)
        }

        RbacPolicyManager.instance = mgr

        val pc = PerspectiveContext.get(context)
        perspectiveContext = pc
        RbacComponents.ALL.forEach { spec ->
            pc.componentRegistry.registerComponent(spec.descriptor)
            pc.componentModelDelegateRegistry.register(spec.id, RbacDelegateRegistry.factoryFor(spec.id))
            logger.debug("Registered Forge RBAC component: {}", spec.id)
        }
    }

    override fun startup(activationState: LicenseState) {
        RbacPolicyManager.instance.reload()
        scheduler = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "forge-rbac-policy-sync").apply { isDaemon = true }
        }.also { exec ->
            exec.scheduleWithFixedDelay(
                {
                    try {
                        RbacPolicyManager.instance.reload()
                    } catch (ex: Exception) {
                        logger.warn("Periodic RBAC policy sync failed: {}", ex.message)
                    }
                },
                60L,
                60L,
                TimeUnit.SECONDS,
            )
        }
        logger.info("Forge RBAC started (policy version: {}).", RbacPolicyManager.instance.currentSnapshot().version)
    }

    override fun shutdown() {
        scheduler?.shutdownNow()
        scheduler = null
        val pc = perspectiveContext ?: return
        RbacComponents.ALL.forEach { spec ->
            pc.componentRegistry.removeComponent(spec.id)
            pc.componentModelDelegateRegistry.remove(spec.id)
        }
        logger.info("Forge RBAC shut down.")
    }

    override fun initializeScriptManager(manager: ScriptManager) {
        manager.addScriptModule(
            "system.forge.rbac",
            RbacScriptModule(),
            PropertiesFileDocProvider(),
        )
    }

    override fun configureFunctionFactory(factory: ExpressionFunctionManager) {
        RbacExpressionFunctions.register(factory)
    }

    override fun getMountedResourceFolder(): Optional<String> = Optional.of("static")

    override fun getMountPathAlias(): Optional<String> = Optional.of(RbacMeta.MOUNT_ALIAS)

    override fun isFreeModule(): Boolean = true

    override fun isMakerEditionCompatible(): Boolean = true
}
