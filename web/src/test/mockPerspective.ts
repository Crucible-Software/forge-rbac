import { vi } from 'vitest'
import type { ComponentProps, PlainObject } from '@inductiveautomation/perspective-client'

export interface MockPerspectiveHarness<P extends PlainObject> {
  componentProps: ComponentProps<P>
  writes: Array<{ path: string; value: unknown }>
  events: Array<{ name: string; payload: unknown }>
}

export function createMockPerspectiveProps<P extends PlainObject>(
  props: P,
  extra?: Partial<ComponentProps<P>>,
): MockPerspectiveHarness<P> {
  const writes: Array<{ path: string; value: unknown }> = []
  const events: Array<{ name: string; payload: unknown }> = []

  const propTree = {
    write: vi.fn((path: string, value: unknown) => {
      writes.push({ path, value })
    }),
    read: vi.fn(),
    readObject: vi.fn(),
    readArray: vi.fn(),
    readString: vi.fn(),
    readBoolean: vi.fn(),
    readNumber: vi.fn(),
  }

  const componentEvents = {
    fireComponentEvent: vi.fn((name: string, payload: unknown) => {
      events.push({ name, payload })
    }),
  }

  const emit = vi.fn((config?: { classes?: string[] }) => ({
    className: (config?.classes ?? []).join(' '),
    'data-component': 'forge-mock',
  }))

  const store = {
    props: propTree,
    viewMountPath: 'main',
    addressPathString: '0:0',
    delegate: undefined,
    view: undefined,
  }

  const componentProps = {
    props,
    emit,
    store,
    componentEvents,
    ...extra,
  } as unknown as ComponentProps<P>

  return { componentProps, writes, events }
}
