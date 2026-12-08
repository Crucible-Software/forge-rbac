import React from 'react'
import { beforeEach, describe, expect, it } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { createMockPerspectiveProps } from '@/test/mockPerspective'
import {
  evaluatePolicy,
  matchTargetBindings,
  PolicySnapshot,
} from '@/core/policyEngine'
import { rbacRuntime } from '@/core/rbacStore'
import { RbacZoneComponent, RbacZoneProps } from '@/components/RbacZone'
import { RbacGateComponent, RbacGateProps } from '@/components/RbacGate'
import { EscalationHostComponent, EscalationHostProps } from '@/components/EscalationHost'
import { RbacAdminMatrixComponent, RbacAdminMatrixProps } from '@/components/RbacAdminMatrix'

const TEST_SNAPSHOT: PolicySnapshot = {
  schemaVersion: '1.0',
  version: 'test-1',
  roleHierarchy: {
    admin: ['ops-supervisor', 'controls-eng'],
    'ops-supervisor': ['ops-shiftlead'],
    'ops-shiftlead': ['ops-operator'],
  },
  roleAliases: {
    'operations.supervisor': 'ops-supervisor',
  },
  permissions: [
    {
      key: 'equipment.control',
      defaultOnDenied: 'readonly',
      escalation: {
        allowed: true,
        approverRoles: ['ops-supervisor'],
        requireReason: true,
        allowSelfEscalation: false,
        maxZoneTtlSec: 300,
      },
    },
    {
      key: 'equipment.pid.tune',
      defaultOnDenied: 'escalate',
      escalation: {
        allowed: true,
        approverRoles: ['ops-supervisor', 'controls-eng'],
        requireReason: true,
        allowSelfEscalation: false,
        maxZoneTtlSec: 300,
      },
    },
  ],
  roleGrants: [
    {
      id: 'rg-op',
      role: 'ops-operator',
      permission: 'equipment.control',
      scope: 'SITE01/AREA_A/*',
      effect: 'allow',
    },
    {
      id: 'rg-sup',
      role: 'ops-supervisor',
      permission: 'equipment.pid.tune',
      scope: 'SITE01/*',
      effect: 'allow',
    },
  ],
  userOverrides: [],
  targetBindings: [
    {
      id: 'tb-audit',
      tier: 2,
      enabled: true,
      enforcement: 'audit',
      match: {
        project: '*',
        viewPattern: 'Faceplates/PID_*',
        componentTypes: ['ia.input.*'],
        excludeNames: ['Close*'],
      },
      permission: 'equipment.pid.tune',
      onDenied: 'escalate',
      priority: 10,
    },
  ],
}

describe('Forge RBAC Core & Components', () => {
  beforeEach(() => {
    rbacRuntime.setLocalState({
      snapshot: TEST_SNAPSHOT,
      subject: {
        userName: 'op1',
        email: 'op1@plant01.local',
        roles: ['ops-operator'],
        sessionId: 'sess-1',
        authenticated: true,
      },
      activeTokens: [],
      stale: false,
    })
  })

  it('evaluates aliases, hierarchy, ISA-95 scopes, and Tier-2 target bindings', () => {
    const legacySup = evaluatePolicy(
      { roles: ['operations.supervisor'], authenticated: true },
      'equipment.control',
      '[Plant01]SITE01/AREA_A/TK_101',
      TEST_SNAPSHOT,
    )
    expect(legacySup.allowed).toBe(true)

    const hits = matchTargetBindings(
      'SCADA',
      'Faceplates/PID_Tank',
      'ia.input.button',
      'TuneBtn',
      [],
      TEST_SNAPSHOT,
    )
    expect(hits).toHaveLength(1)
    expect(hits[0].enforcement).toBe('audit')
  })

  it('shields RbacZone in View-Only mode, cascades scope/domain to nested RbacGate, and unlocks via Badge EscalationHost', async () => {
    const zoneMock = createMockPerspectiveProps<RbacZoneProps>({
      domain: 'equipment',
      writePermission: 'pid.tune',
      scope: '[Plant01]SITE01/AREA_A/TK_101',
      onDenied: 'readonly',
      allowZoneEscalation: true,
      bannerStyle: 'compact',
      direction: 'column',
      gap: '8px',
      viewPath: '',
      viewParams: {},
    })
    const gateMock = createMockPerspectiveProps<RbacGateProps>({
      permission: 'pid.tune',
      scope: '',
      mode: 'escalate',
      showLockBadge: true,
      viewPath: '',
      viewParams: {},
    })
    const hostMock = createMockPerspectiveProps<EscalationHostProps>({
      title: 'Supervisor Override Required',
      authModes: ['badge', 'credentials'],
      reasonPresets: ['Emergency process adjustment'],
      allowZoneUnlock: true,
      defaultZoneTtlSec: 300,
    })

    render(
      <>
        <EscalationHostComponent {...hostMock.componentProps} />
        <RbacZoneComponent {...zoneMock.componentProps}>
          <RbacGateComponent {...gateMock.componentProps}>
            <button type="button">Write Setpoint</button>
          </RbacGateComponent>
        </RbacZoneComponent>
      </>,
    )

    // Initially locked in View-Only mode for ops-operator on equipment.pid.tune
    expect(screen.getByTestId('forge-rbac-zone')).toHaveAttribute('data-rbac-allowed', 'false')
    expect(screen.getByTestId('forge-rbac-zone-banner')).toHaveTextContent('View Only')
    expect(screen.getByTestId('forge-rbac-gate')).toHaveAttribute('data-rbac-allowed', 'false')

    // Click Supervisor Override -> modal opens
    fireEvent.click(screen.getByTestId('forge-rbac-zone-escalate'))
    expect(screen.getByTestId('forge-rbac-escalation-modal')).toBeInTheDocument()

    // Tap badge + select reason preset + submit
    fireEvent.change(screen.getByTestId('forge-rbac-badge-input'), {
      target: { value: 'SUP-1001' },
    })
    fireEvent.click(screen.getByText('Emergency process adjustment'))
    fireEvent.click(screen.getByTestId('forge-rbac-escalation-submit'))

    await waitFor(() => {
      expect(screen.getByTestId('forge-rbac-zone')).toHaveAttribute('data-rbac-allowed', 'true')
    })
    expect(screen.getByTestId('forge-rbac-gate')).toHaveAttribute('data-rbac-allowed', 'true')
    expect(screen.getByTestId('forge-rbac-countdown')).toBeInTheDocument()

    // Click Lock Now -> returns to View-Only mode
    fireEvent.click(screen.getByTestId('forge-rbac-zone-lock-now'))
    expect(screen.getByTestId('forge-rbac-zone')).toHaveAttribute('data-rbac-allowed', 'false')
  })

  it('hides RbacGate when mode=hide and user lacks permission', () => {
    const gateMock = createMockPerspectiveProps<RbacGateProps>({
      permission: 'equipment.pid.tune',
      scope: 'SITE01/AREA_A/TK_101',
      mode: 'hide',
      showLockBadge: true,
      viewPath: '',
      viewParams: {},
    })
    render(
      <RbacGateComponent {...gateMock.componentProps}>
        <button type="button">Hidden Control</button>
      </RbacGateComponent>,
    )
    expect(screen.getByTestId('forge-rbac-gate')).toHaveStyle({ display: 'none' })
  })

  it('renders RbacAdminMatrix tabs: toggles role grants, Tier-2 Audit/Enforce, and simulates 6-step explain trace', () => {
    const adminMock = createMockPerspectiveProps<RbacAdminMatrixProps>({
      title: 'Plant RBAC Matrix',
      defaultTab: 'matrix',
      readOnly: false,
      applyLocalMutations: true,
      scopeFilter: '*',
      showHeader: true,
      showSimulator: true,
      showAuditTab: true,
    })

    render(<RbacAdminMatrixComponent {...adminMock.componentProps} />)

    // Tab 1: Matrix renders policy version & role cells
    expect(screen.getByTestId('forge-rbac-policy-version')).toHaveTextContent('test-1')
    const pidCell = screen.getByTestId('matrix-cell-ops-operator-equipment.pid.tune')
    expect(pidCell).toHaveTextContent('—')

    // Click cell to grant Allow -> updates live snapshot
    fireEvent.click(pidCell)
    expect(screen.getByTestId('matrix-cell-ops-operator-equipment.pid.tune')).toHaveTextContent('Allow')

    // Tab 3: Tier-2 Rules -> toggle Audit -> Enforce
    fireEvent.click(screen.getByTestId('forge-rbac-tab-bindings'))
    const modeBtn = screen.getByTestId('binding-mode-tb-audit')
    expect(modeBtn).toHaveTextContent('AUDIT (DRY-RUN)')
    fireEvent.click(modeBtn)
    expect(screen.getByTestId('binding-mode-tb-audit')).toHaveTextContent('ENFORCE')

    // Tab 4: Live Access Simulator with 6-step trace
    fireEvent.click(screen.getByTestId('forge-rbac-tab-simulator'))
    fireEvent.change(screen.getByTestId('forge-rbac-sim-roles'), {
      target: { value: 'operations.supervisor' },
    })
    fireEvent.change(screen.getByTestId('forge-rbac-sim-perm'), {
      target: { value: 'equipment.pid.tune' },
    })
    fireEvent.change(screen.getByTestId('forge-rbac-sim-scope'), {
      target: { value: '[PLC1]SITE01/AREA_A/TK_101' },
    })
    expect(screen.getByTestId('forge-rbac-sim-verdict')).toHaveTextContent('ALLOWED')
    expect(screen.getByText('Precedence Evaluation Trace')).toBeInTheDocument()
  })
})
