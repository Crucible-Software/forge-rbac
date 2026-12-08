import React from 'react'

export abstract class ComponentStoreDelegate {
  component: unknown
  constructor(component: unknown) {
    this.component = component
  }
  fireEvent(_eventName: string, _eventObject: Record<string, unknown>): void {
    // overridden in tests
  }
  abstract handleEvent(eventName: string, eventObject: Record<string, unknown>): void
}

export const ComponentRegistry = {
  register: () => {},
}

export const PageStore = {
  instanceKeyFor: (viewPath: string, mountPath: string) => `${viewPath}@${mountPath}`,
}

export const View: React.FC<{ resourcePath: string }> = ({ resourcePath }) =>
  React.createElement('div', { 'data-mock-view': resourcePath }, resourcePath)
