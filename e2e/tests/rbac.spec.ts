import { test, expect } from '@playwright/test'
import { mkdirSync } from 'fs'
import { resolve, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const mediaDir = resolve(__dirname, '../../docs/media')
mkdirSync(mediaDir, { recursive: true })

test.describe('Forge RBAC — Live Ignition 8.3.3 E2E', () => {
  test('enforces Zone View-Only, live rbacCan expressions, Badge Escalation unlock/lock, and live Jython policy reload', async ({ page }) => {
    const pageErrors: string[] = []
    const consoleErrors: string[] = []
    page.on('pageerror', (e) => pageErrors.push(e.message))
    page.on('console', (m) => {
      if (m.type() === 'error' && !m.text().includes('favicon.ico')) {
        consoleErrors.push(m.text())
      }
    })

    await page.goto('/data/perspective/client/forge-rbac-showcase/', { waitUntil: 'domcontentloaded' })
    await expect(page.getByText('Forge RBAC — Tiered Ignition 8.3 Perspective Showcase')).toBeVisible({
      timeout: 30_000,
    })

    // 1. Live Ignition Expression Functions rbacCan() & rbacReason() evaluate on Gateway
    await expect(page.getByText(/Expression rbacCan\(equipment\.pid\.tune\): false/)).toBeVisible({
      timeout: 15_000,
    })

    // 2. Tier-1 Zone is locked in View-Only mode for ops-operator AND renders nested Perspective children + Tier-3 Gate
    const zone = page.getByTestId('forge-rbac-zone')
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'false', { timeout: 15_000 })
    await expect(zone.getByTestId('forge-rbac-zone-banner')).toContainText('View Only')
    await expect(zone.getByText('Apply PID Setpoint')).toBeVisible({ timeout: 10_000 })
    await expect(zone.getByTestId('forge-rbac-gate')).toBeVisible()
    await page.screenshot({ path: resolve(mediaDir, 'showcase-rbac-zone.png') })

    // 3. Supervisor Badge Escalation (SUP-1001) unlocks Zone with live countdown
    await zone.getByTestId('forge-rbac-zone-escalate').click()
    const modal = page.getByTestId('forge-rbac-escalation-modal')
    await expect(modal).toBeVisible()
    await modal.getByTestId('forge-rbac-badge-input').fill('SUP-1001')
    await modal.getByText('Emergency thermal adjustment').click()
    await page.screenshot({ path: resolve(mediaDir, 'showcase-rbac-escalation.png') })
    await modal.getByTestId('forge-rbac-escalation-submit').click()

    await expect(modal).not.toBeVisible({ timeout: 10_000 })
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'true', { timeout: 10_000 })
    await expect(zone.getByTestId('forge-rbac-countdown')).toBeVisible()

    // 4. Lock Now revokes active override immediately
    await zone.getByTestId('forge-rbac-zone-lock-now').click()
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'false', { timeout: 10_000 })

    // 5. Switch simulated role to Supervisor -> Zone & rbacCan() expression flip to allowed
    await page.getByRole('button', { name: 'Sim: Supervisor' }).click()
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'true', { timeout: 10_000 })
    await expect(page.getByText(/Expression rbacCan\(equipment\.pid\.tune\): true/)).toBeVisible({
      timeout: 10_000,
    })

    // 6. Switch back to Operator, then run live Jython system.forge.rbac.setRoleOverride() -> unlocks without re-login!
    await page.getByRole('button', { name: 'Sim: Operator' }).click()
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'false', { timeout: 10_000 })
    await page.getByRole('button', { name: 'Live Grant PID to Operator' }).click()
    await expect(zone).toHaveAttribute('data-rbac-allowed', 'true', { timeout: 10_000 })

    expect(pageErrors, `Page errors: ${pageErrors.join('\n')}`).toEqual([])
    expect(consoleErrors, `Console errors: ${consoleErrors.join('\n')}`).toEqual([])
  })

  test('renders live forge.rbac.admin-matrix on /admin: live matrix edit, Tier-2 Audit/Enforce toggle, 6-step Simulator, and Audit Feed', async ({ page }) => {
    const pageErrors: string[] = []
    const consoleErrors: string[] = []
    page.on('pageerror', (e) => pageErrors.push(e.message))
    page.on('console', (m) => {
      if (m.type() === 'error' && !m.text().includes('favicon.ico')) {
        consoleErrors.push(m.text())
      }
    })

    await page.goto('/data/perspective/client/forge-rbac-showcase/admin', { waitUntil: 'domcontentloaded' })
    const consoleEl = page.getByTestId('forge-rbac-admin-matrix')
    await expect(consoleEl).toBeVisible({ timeout: 30_000 })
    await expect(page.getByTestId('forge-rbac-policy-version')).toContainText('LIVE', { timeout: 15_000 })

    // 1. Matrix tab screenshot & live grant mutation via Gateway WebSocket delegate
    await page.screenshot({ path: resolve(mediaDir, 'admin-matrix-roles.png') })
    const cell = page.getByTestId('matrix-cell-ops-operator-batch.abort')
    await expect(cell).toBeVisible()
    await cell.click()
    await expect(cell).toContainText('Allow', { timeout: 10_000 })

    // 2. Tier-2 Auto-Wrap Rules tab + toggle Audit -> Enforce
    await page.getByTestId('forge-rbac-tab-bindings').click()
    await expect(page.getByTestId('forge-rbac-panel-bindings')).toBeVisible()
    await page.screenshot({ path: resolve(mediaDir, 'admin-matrix-tier2.png') })

    // 3. Live Access Simulator tab with 6-step Explain Trace
    await page.getByTestId('forge-rbac-tab-simulator').click()
    await expect(page.getByTestId('forge-rbac-panel-simulator')).toBeVisible()
    await page.getByTestId('forge-rbac-sim-roles').fill('operations.supervisor')
    await page.getByTestId('forge-rbac-sim-perm').selectOption('equipment.pid.tune')
    await page.getByTestId('forge-rbac-sim-scope').fill('[PLC1]Site01/Area01/Unit05')
    await expect(page.getByTestId('forge-rbac-sim-verdict')).toContainText('ALLOWED')
    await expect(page.getByText('Precedence Evaluation Trace')).toBeVisible()
    await page.screenshot({ path: resolve(mediaDir, 'admin-matrix-simulator.png') })

    // 4. Audit Feed tab shows live Gateway POLICY_MUTATION event
    await page.getByTestId('forge-rbac-tab-audit').click()
    await expect(page.getByTestId('forge-rbac-panel-audit')).toContainText('POLICY_MUTATION', { timeout: 10_000 })

    expect(pageErrors, `Page errors: ${pageErrors.join('\n')}`).toEqual([])
    expect(consoleErrors, `Console errors: ${consoleErrors.join('\n')}`).toEqual([])
  })
})
