package rbac

import (
	"path"
	"sort"
	"strings"
	"sync"
)

// Privilege represents an atomic Proxmox VE style functional capability.
type Privilege string

const (
	// System domain
	PrivSysAudit  Privilege = "Sys.Audit"
	PrivSysModify Privilege = "Sys.Modify"

	// Access & Identity domain
	PrivAccessUserAudit  Privilege = "Access.User.Audit"
	PrivAccessUserModify Privilege = "Access.User.Modify"
	PrivAccessPermModify Privilege = "Access.Permissions.Modify"

	// Distributed Edge Node domain
	PrivNodeAudit    Privilege = "Node.Audit"
	PrivNodeAllocate Privilege = "Node.Allocate"
	PrivNodeConfig   Privilege = "Node.Config"

	// Network domain
	PrivNetworkAudit     Privilege = "Network.Audit"
	PrivNetworkAllocate  Privilege = "Network.Allocate"
	PrivNetworkConfig    Privilege = "Network.Config"
	PrivNetworkRoute     Privilege = "Network.Route"
	PrivNetworkFirewall  Privilege = "Network.Firewall"
	PrivNetworkReconcile Privilege = "Network.Reconcile"

	// Peer / Device domain
	PrivPeerAudit          Privilege = "Peer.Audit"
	PrivPeerAllocateSelf   Privilege = "Peer.AllocateSelf"
	PrivPeerAllocate       Privilege = "Peer.Allocate"
	PrivPeerConfigRateLim  Privilege = "Peer.Config.RateLimit"
	PrivPeerPowerMgmt      Privilege = "Peer.PowerMgmt"
)

// PrivilegeDescriptor provides human-readable metadata for UI role editor matrices.
type PrivilegeDescriptor struct {
	Code        Privilege `json:"code"`
	Domain      string    `json:"domain"`
	Label       string    `json:"label"`
	Description string    `json:"description"`
}

var allPrivilegeDescriptors = []PrivilegeDescriptor{
	{PrivSysAudit, "System", "系统只读审计", "查看总览监控大盘、驱动运行状态与全局审计日志"},
	{PrivSysModify, "System", "系统全局设置", "修改系统设置、管理外部扩展 Webhook 插件"},
	{PrivAccessUserAudit, "Access", "用户与配额查看", "查看用户、用户组、配额消耗与兑换码记录"},
	{PrivAccessUserModify, "Access", "用户与配额管理", "创建/编辑/禁用用户与用户组、调整配额、批量生成兑换码"},
	{PrivAccessPermModify, "Access", "角色与权限委派", "管理自定义角色并在有权限的资源路径上配置 Access ACL"},
	{PrivNodeAudit, "Node", "边缘节点监控", "查看边缘 Agent 节点心跳、负载与底层能力报告"},
	{PrivNodeAllocate, "Node", "边缘节点部署", "注册/删除边缘节点、轮换节点 Token、获取一键部署命令"},
	{PrivNodeConfig, "Node", "边缘节点配置", "修改边缘节点连接地址、流量计费倍率与维护排水状态"},
	{PrivNetworkAudit, "Network", "网络拓扑查看", "查看组网详情、网关状态与路由列表"},
	{PrivNetworkAllocate, "Network", "网络创建与销毁", "创建新的组网实例或销毁现有网络"},
	{PrivNetworkConfig, "Network", "网络参数配置", "修改网络 DNS、Endpoint、MTU、隔离模式与出口开关"},
	{PrivNetworkRoute, "Network", "子网路由管理", "新增、修改或删除该网络的子网路由规则"},
	{PrivNetworkFirewall, "Network", "流量防火墙管理", "配置该网络的数据面 nftables 流量过滤规则"},
	{PrivNetworkReconcile, "Network", "内核状态调谐", "手动触发该网络在边缘节点上的全量状态自愈调谐"},
	{PrivPeerAudit, "Peer", "全网设备查看", "查看该作用域下所有成员的设备列表与历史流量曲线"},
	{PrivPeerAllocateSelf, "Peer", "个人设备自服务", "在授权网络下注册、改名、删除本人名下设备及生成接入码"},
	{PrivPeerAllocate, "Peer", "任意设备管理", "为任意用户分配或移除该作用域下的设备"},
	{PrivPeerConfigRateLim, "Peer", "单设备限速覆盖", "单独覆盖某台设备的上下行限速参数"},
	{PrivPeerPowerMgmt, "Peer", "设备启停与吊销", "启用、挂起、强制踢下线设备或吊销设备同步凭证"},
}

func AllPrivilegeDescriptors() []PrivilegeDescriptor {
	out := make([]PrivilegeDescriptor, len(allPrivilegeDescriptors))
	copy(out, allPrivilegeDescriptors)
	return out
}

func AllPrivileges() []Privilege {
	out := make([]Privilege, len(allPrivilegeDescriptors))
	for i, d := range allPrivilegeDescriptors {
		out[i] = d.Code
	}
	return out
}

func IsValidPrivilege(p Privilege) bool {
	for _, d := range allPrivilegeDescriptors {
		if d.Code == p {
			return true
		}
	}
	return false
}

// Built-in Role IDs aligned with Proxmox VE conventions.
const (
	RoleAdministrator = "Administrator"
	RoleNoAccess      = "NoAccess"
	RoleAuditor       = "Auditor"
	RoleNodeAdmin     = "NodeAdmin"
	RoleNetworkAdmin  = "NetworkAdmin"
	RoleNetworkMember = "NetworkMember"
)

type RoleDefinition struct {
	ID         string      `json:"id"`
	Comment    string      `json:"comment"`
	Privileges []Privilege `json:"privileges"`
	IsBuiltin  bool        `json:"is_builtin"`
}

func BuiltinRoleDefinitions() []RoleDefinition {
	return []RoleDefinition{
		{
			ID:         RoleAdministrator,
			Comment:    "系统超级管理员，拥有所有功能与资源的完全控制权",
			Privileges: AllPrivileges(),
			IsBuiltin:  true,
		},
		{
			ID:         RoleNoAccess,
			Comment:    "显式禁止访问（用于在特定子路径覆盖并阻断父路径继承的权限）",
			Privileges: []Privilege{},
			IsBuiltin:  true,
		},
		{
			ID:      RoleAuditor,
			Comment: "全局或局部只读审计员，可查看监控、配置与日志但不可修改",
			Privileges: []Privilege{
				PrivSysAudit, PrivAccessUserAudit, PrivNodeAudit, PrivNetworkAudit, PrivPeerAudit,
			},
			IsBuiltin: true,
		},
		{
			ID:      RoleNodeAdmin,
			Comment: "边缘节点运维管理员，可部署和配置授权作用域下的边缘网关节点",
			Privileges: []Privilege{
				PrivNodeAudit, PrivNodeAllocate, PrivNodeConfig,
			},
			IsBuiltin: true,
		},
		{
			ID:      RoleNetworkAdmin,
			Comment: "局部网络运维管理员，可全权管理指定网络的参数、路由、防火墙与设备",
			Privileges: []Privilege{
				PrivNetworkAudit, PrivNetworkConfig, PrivNetworkRoute, PrivNetworkFirewall, PrivNetworkReconcile,
				PrivPeerAudit, PrivPeerAllocateSelf, PrivPeerAllocate, PrivPeerConfigRateLim, PrivPeerPowerMgmt,
			},
			IsBuiltin: true,
		},
		{
			ID:      RoleNetworkMember,
			Comment: "标准组网/合租成员，仅可查看授权网络并在个人配额内管理本人设备",
			Privileges: []Privilege{
				PrivNetworkAudit, PrivPeerAllocateSelf,
			},
			IsBuiltin: true,
		},
	}
}

type SubjectType string

const (
	SubjectUser  SubjectType = "user"
	SubjectGroup SubjectType = "group"
	SubjectToken SubjectType = "token"
)

// Subject represents the authenticated caller (a User or an API Token with optional privilege separation).
type Subject struct {
	UserID         string
	IsSuperadmin   bool
	APITokenID     string
	IsPrivSepToken bool
}

type GrantEntry struct {
	Path        string
	SubjectType SubjectType
	SubjectID   string
	RoleID      string
	Propagate   bool
}

type PrivilegeSet map[Privilege]struct{}

func NewPrivilegeSet(privs ...Privilege) PrivilegeSet {
	s := make(PrivilegeSet, len(privs))
	for _, p := range privs {
		s[p] = struct{}{}
	}
	return s
}

func (s PrivilegeSet) Has(p Privilege) bool {
	_, ok := s[p]
	return ok
}

func (s PrivilegeSet) Clone() PrivilegeSet {
	out := make(PrivilegeSet, len(s))
	for k := range s {
		out[k] = struct{}{}
	}
	return out
}

func (s PrivilegeSet) SortedSlice() []Privilege {
	out := make([]Privilege, 0, len(s))
	for p := range s {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func intersectSets(a, b PrivilegeSet) PrivilegeSet {
	out := make(PrivilegeSet)
	for k := range a {
		if b.Has(k) {
			out[k] = struct{}{}
		}
	}
	return out
}

// NormalizePath cleans and normalizes a resource path (e.g. "/networks/123/" -> "/networks/123").
func NormalizePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." {
		return "/"
	}
	return cleaned
}

// AncestorChain returns ordered resource paths from root "/" down to targetPath inclusive.
// Example: "/networks/net-1/peers/p-1" -> ["/", "/networks", "/networks/net-1", "/networks/net-1/peers", "/networks/net-1/peers/p-1"]
func AncestorChain(targetPath string) []string {
	norm := NormalizePath(targetPath)
	if norm == "/" {
		return []string{"/"}
	}
	segments := strings.Split(strings.TrimPrefix(norm, "/"), "/")
	chain := make([]string, 0, len(segments)+1)
	chain = append(chain, "/")
	curr := ""
	for _, seg := range segments {
		curr += "/" + seg
		chain = append(chain, curr)
	}
	return chain
}

// Engine holds a concurrency-safe, versioned in-memory snapshot of Roles, Group memberships, and Path ACL Grants.
type Engine struct {
	mu          sync.RWMutex
	version     uint64
	roles       map[string]PrivilegeSet
	userGroups  map[string][]string       // userID -> []groupID
	grantsByKey map[string][]GrantEntry   // normalizedPath -> grants
}

func NewEngine() *Engine {
	e := &Engine{
		roles:       make(map[string]PrivilegeSet),
		userGroups:  make(map[string][]string),
		grantsByKey: make(map[string][]GrantEntry),
	}
	// Preload builtin roles so the engine is functional immediately even before DB sync.
	for _, r := range BuiltinRoleDefinitions() {
		e.roles[r.ID] = NewPrivilegeSet(r.Privileges...)
	}
	return e
}

// Reload atomically replaces the RBAC snapshot and increments the generation version.
func (e *Engine) Reload(roles []RoleDefinition, userGroups map[string][]string, grants []GrantEntry) {
	roleMap := make(map[string]PrivilegeSet, len(roles)+len(BuiltinRoleDefinitions()))
	for _, r := range BuiltinRoleDefinitions() {
		roleMap[r.ID] = NewPrivilegeSet(r.Privileges...)
	}
	for _, r := range roles {
		roleMap[r.ID] = NewPrivilegeSet(r.Privileges...)
	}

	groupMap := make(map[string][]string, len(userGroups))
	for uid, gids := range userGroups {
		copied := make([]string, len(gids))
		copy(copied, gids)
		groupMap[uid] = copied
	}

	grantMap := make(map[string][]GrantEntry)
	for _, g := range grants {
		p := NormalizePath(g.Path)
		g.Path = p
		grantMap[p] = append(grantMap[p], g)
	}

	e.mu.Lock()
	e.roles = roleMap
	e.userGroups = groupMap
	e.grantsByKey = grantMap
	e.version++
	e.mu.Unlock()
}

// Has checks whether subject holds required privilege on targetPath.
func (e *Engine) Has(subject Subject, targetPath string, required Privilege) bool {
	return e.Resolve(subject, targetPath).Has(required)
}

// HasAnywhere checks whether subject holds required privilege on root "/" or any granted resource path.
func (e *Engine) HasAnywhere(subject Subject, required Privilege) bool {
	if e.Has(subject, "/", required) {
		return true
	}
	e.mu.RLock()
	paths := make([]string, 0, len(e.grantsByKey))
	for p := range e.grantsByKey {
		paths = append(paths, p)
	}
	e.mu.RUnlock()

	for _, p := range paths {
		if e.Has(subject, p, required) {
			return true
		}
	}
	return false
}

// Resolve evaluates effective privileges for subject on targetPath following Proxmox VE inheritance rules:
// 1. Ancestor grants apply only when Propagate == true; exact path grants always apply.
// 2. More-specific child paths override inherited parent roles (including NoAccess revoking access).
// 3. At the same path level, direct User grants override Group grants; multiple Group grants union together.
// 4. Privilege-separated API Tokens receive Intersection(UserPrivileges, TokenPrivileges).
func (e *Engine) Resolve(subject Subject, targetPath string) PrivilegeSet {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var userSet PrivilegeSet
	if subject.IsSuperadmin {
		userSet = NewPrivilegeSet(AllPrivileges()...)
	} else {
		userSet = e.resolveUserLocked(subject.UserID, targetPath)
	}

	if subject.APITokenID != "" && subject.IsPrivSepToken {
		tokenSet := e.resolveTokenLocked(subject.APITokenID, targetPath)
		return intersectSets(userSet, tokenSet)
	}
	return userSet
}

func (e *Engine) resolveUserLocked(userID string, targetPath string) PrivilegeSet {
	chain := AncestorChain(targetPath)
	groups := e.userGroups[userID]
	groupLookup := make(map[string]struct{}, len(groups))
	for _, gid := range groups {
		groupLookup[gid] = struct{}{}
	}

	effective := make(PrivilegeSet)
	for i, levelPath := range chain {
		isExactTarget := i == len(chain)-1
		grants := e.grantsByKey[levelPath]
		if len(grants) == 0 {
			continue
		}

		var directUserRoles []string
		var matchedGroupRoles []string

		for _, g := range grants {
			if !isExactTarget && !g.Propagate {
				continue
			}
			switch g.SubjectType {
			case SubjectUser:
				if g.SubjectID == userID {
					directUserRoles = append(directUserRoles, g.RoleID)
				}
			case SubjectGroup:
				if _, inGroup := groupLookup[g.SubjectID]; inGroup {
					matchedGroupRoles = append(matchedGroupRoles, g.RoleID)
				}
			}
		}

		// User Overrides Group at the exact same path level
		if len(directUserRoles) > 0 {
			effective = e.compileRoleListLocked(directUserRoles)
		} else if len(matchedGroupRoles) > 0 {
			effective = e.compileRoleListLocked(matchedGroupRoles)
		}
	}
	return effective
}

func (e *Engine) resolveTokenLocked(tokenID string, targetPath string) PrivilegeSet {
	chain := AncestorChain(targetPath)
	effective := make(PrivilegeSet)
	for i, levelPath := range chain {
		isExactTarget := i == len(chain)-1
		grants := e.grantsByKey[levelPath]
		if len(grants) == 0 {
			continue
		}
		var tokenRoles []string
		for _, g := range grants {
			if !isExactTarget && !g.Propagate {
				continue
			}
			if g.SubjectType == SubjectToken && g.SubjectID == tokenID {
				tokenRoles = append(tokenRoles, g.RoleID)
			}
		}
		if len(tokenRoles) > 0 {
			effective = e.compileRoleListLocked(tokenRoles)
		}
	}
	return effective
}

// compileRoleListLocked unions privileges across roles assigned on the same path level.
// If NoAccess is explicitly assigned alongside no positive roles (or as the sole direct override), it returns empty set.
func (e *Engine) compileRoleListLocked(roleIDs []string) PrivilegeSet {
	merged := make(PrivilegeSet)
	hasPositiveRole := false
	for _, rid := range roleIDs {
		if rid == RoleNoAccess {
			continue
		}
		if pset, exists := e.roles[rid]; exists {
			hasPositiveRole = true
			for p := range pset {
				merged[p] = struct{}{}
			}
		}
	}
	if !hasPositiveRole {
		return make(PrivilegeSet)
	}
	return merged
}

// CompileTree evaluates effective privileges across standard system paths plus all known dynamic resource paths.
func (e *Engine) CompileTree(subject Subject, extraPaths ...string) map[string][]Privilege {
	e.mu.RLock()
	candidateSet := map[string]struct{}{
		"/":         {},
		"/system":   {},
		"/access":   {},
		"/nodes":    {},
		"/networks": {},
	}
	for p := range e.grantsByKey {
		candidateSet[p] = struct{}{}
	}
	for _, p := range extraPaths {
		candidateSet[NormalizePath(p)] = struct{}{}
	}
	e.mu.RUnlock()

	tree := make(map[string][]Privilege, len(candidateSet))
	for p := range candidateSet {
		privs := e.Resolve(subject, p).SortedSlice()
		if len(privs) > 0 {
			tree[p] = privs
		}
	}
	return tree
}
