import React from 'react'
import {
  ComponentStore,
  PageStore,
  PlainObject,
  View,
} from '@inductiveautomation/perspective-client'

export interface EmbeddedPerspectiveViewProps {
  store?: ComponentStore
  viewPath: string
  viewParams?: Record<string, unknown>
  slotId: string
  className?: string
  style?: React.CSSProperties
}

/**
 * Mounts an Ignition Perspective View inside a custom React tree (Flow Diagram node,
 * Zoom & Pan canvas, or Map marker popup).
 *
 * Uses a deterministic mountPath scoped under the parent ComponentStore + slotId so
 * multiple embedded views never collide in Perspective's PageStore.
 */
export const EmbeddedPerspectiveView: React.FC<EmbeddedPerspectiveViewProps> = ({
  store,
  viewPath,
  viewParams,
  slotId,
  className,
  style,
}) => {
  if (!viewPath) {
    return (
      <div
        className={className}
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          width: '100%',
          height: '100%',
          color: 'var(--forge-text-muted)',
          fontSize: 12,
          padding: 8,
          ...style,
        }}
      >
        No viewPath configured
      </div>
    )
  }

  const clientStore = store?.view?.page?.parent
  if (!store || !clientStore) {
    // Graceful preview in unit tests / standalone Storybook without a live Gateway session.
    return (
      <div
        data-testid={`embedded-view-mock-${slotId}`}
        data-view-path={viewPath}
        className={className}
        style={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          width: '100%',
          height: '100%',
          padding: 8,
          fontSize: 11,
          color: 'var(--forge-text-muted)',
          ...style,
        }}
      >
        <strong>{viewPath}</strong>
      </div>
    )
  }

  const mountPath = `${store.viewMountPath}.${store.addressPathString}.${slotId}`
  const instanceKey = PageStore.instanceKeyFor(viewPath, mountPath)

  return (
    <div
      className={className}
      data-forge-embedded-view={viewPath}
      style={{ width: '100%', height: '100%', position: 'relative', ...style }}
    >
      <View
        key={instanceKey}
        store={clientStore}
        resourcePath={viewPath}
        mountPath={mountPath}
        parent={store}
        params={(viewParams ?? {}) as PlainObject}
        useDefaultWidth={false}
        useDefaultHeight={false}
      />
    </div>
  )
}
