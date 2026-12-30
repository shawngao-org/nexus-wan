import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  Privileges,
  type ACLGrant,
  type GatewayNode,
  type Network,
  type PrivilegeDescriptor,
  type Role,
  type UserGroup,
  type UserSummary,
} from '@nexuswan/shared';
import { Button, Tabs, usePermission, useToast } from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';
import { RolesSubPanel, ACLsSubPanel } from './RolesACLsPanel';
import { GroupsSubPanel, UsersSubPanel } from './UsersGroupsPanel';

type AccessTab = 'users' | 'groups' | 'roles' | 'acls';

export function AccessPage() {
  const { api } = useAuth();
  const { can, canAnyUnder } = usePermission();
  const toast = useToast();

  const canAuditUsers = can('/access', Privileges.AccessUserAudit);

  const [activeTab, setActiveTab] = useState<AccessTab>(canAuditUsers ? 'users' : 'roles');
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [privileges, setPrivileges] = useState<PrivilegeDescriptor[]>([]);
  const [acls, setAcls] = useState<ACLGrant[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [nodes, setNodes] = useState<GatewayNode[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);

  const loadSharedMetadata = useCallback(async () => {
    try {
      const [privList, roleList] = await Promise.all([api.listPrivileges(), api.listRoles()]);
      setPrivileges(privList);
      setRoles(roleList);

      if (canAuditUsers) {
        const [grpList, aclList, usrPage] = await Promise.all([
          api.listGroups(),
          api.listACLs(),
          api.listUsers({ page: 1, page_size: 100 }),
        ]);
        setGroups(grpList);
        setAcls(aclList);
        setUsers(usrPage.items);
      }
      if (canAnyUnder('/nodes', Privileges.NodeAudit)) {
        api.listNodes().then(setNodes).catch(() => undefined);
      }
      if (canAnyUnder('/networks', Privileges.NetworkAudit)) {
        api.listNetworks().then(setNetworks).catch(() => undefined);
      }
    } catch (err) {
      toast.error('加载权限中心元数据失败', extractErrorMessage(err));
    }
  }, [api, canAnyUnder, canAuditUsers, toast]);

  useEffect(() => {
    loadSharedMetadata();
  }, [loadSharedMetadata]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="用户与权限"
        actions={
          <Button variant="secondary" size="sm" onClick={loadSharedMetadata}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>刷新</span>
          </Button>
        }
      />

      <Tabs
        tabs={[
          ...(canAuditUsers
            ? [
                { key: 'users' as const, label: '用户管理', badge: users.length },
                { key: 'groups' as const, label: '用户组', badge: groups.length },
              ]
            : []),
          { key: 'roles', label: '角色权限', badge: roles.length },
          ...(canAuditUsers ? [{ key: 'acls' as const, label: '路径授权', badge: acls.length }] : []),
        ]}
        activeKey={activeTab}
        onChange={setActiveTab}
      />

      {activeTab === 'users' && <UsersSubPanel groups={groups} />}
      {activeTab === 'groups' && (
        <GroupsSubPanel groups={groups} allUsers={users} onChanged={loadSharedMetadata} />
      )}
      {activeTab === 'roles' && (
        <RolesSubPanel roles={roles} privileges={privileges} onChanged={loadSharedMetadata} />
      )}
      {activeTab === 'acls' && (
        <ACLsSubPanel
          acls={acls}
          roles={roles}
          groups={groups}
          users={users}
          nodes={nodes}
          networks={networks}
          onChanged={loadSharedMetadata}
        />
      )}
    </div>
  );
}
