FROM inductiveautomation/ignition:8.3.3

COPY --chown=2003:2003 build/Forge-RBAC-Ignition83-*.unsigned.modl \
  /usr/local/bin/ignition/user-lib/modules/Forge-RBAC-Ignition83.modl

COPY --chown=2003:2003 docker/projects/forge-rbac-showcase \
  /usr/local/bin/ignition/data/projects/forge-rbac-showcase
