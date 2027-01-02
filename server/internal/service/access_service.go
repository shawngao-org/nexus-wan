package service

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/engine"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

type AccessService struct {
	store       *repo.Store
	userRepo    *repo.UserRepo
	rbacRepo    *repo.RBACRepo
	networkRepo *repo.NetworkRepo
	peerRepo    *repo.PeerRepo
	sysRepo     *repo.SystemRepo
	rbacEngine  *rbac.Engine
	vault       *crypto.Vault
	authSvc     *AuthService
	agentHub    *agenthub.Hub
	webhooks    *engine.WebhookDispatcher
	audit       *AuditRecorder
}

func NewAccessService(
	store *repo.Store,
	userRepo *repo.UserRepo,
	rbacRepo *repo.RBACRepo,
	networkRepo *repo.NetworkRepo,
	peerRepo *repo.PeerRepo,
	sysRepo *repo.SystemRepo,
	rbacEngine *rbac.Engine,
	vault *crypto.Vault,
	authSvc *AuthService,
	agentHub *agenthub.Hub,
	webhooks *engine.WebhookDispatcher,
	audit *AuditRecorder,
) *AccessService {
	return &AccessService{
		store:       store,
		userRepo:    userRepo,
		rbacRepo:    rbacRepo,
		networkRepo: networkRepo,
		peerRepo:    peerRepo,
		sysRepo:     sysRepo,
		rbacEngine:  rbacEngine,
		vault:       vault,
		authSvc:     authSvc,
		agentHub:    agentHub,
		webhooks:    webhooks,
		audit:       audit,
	}
}

// --- Privileges & Roles ---

func (s *AccessService) ListPrivileges() []rbac.PrivilegeDescriptor {
	return rbac.AllPrivilegeDescriptors()
}

func (s *AccessService) ListRoles(ctx context.Context, subject rbac.Subject) ([]model.Role, error) {
	if !s.rbacEngine.Has(subject, "/access", rbac.PrivAccessUserAudit) &&
		!s.rbacEngine.HasAnywhere(subject, rbac.PrivAccessPermModify) {
		return nil, apperr.Forbidden("无权查看角色列表")
	}
	return s.rbacRepo.ListRoles(ctx)
}

type RoleUpsertInput struct {
	ID         string           `json:"id"`
	Comment    string           `json:"comment"`
	Privileges []rbac.Privilege `json:"privileges"`
}

func (s *AccessService) CreateRole(ctx context.Context, actor Actor, in RoleUpsertInput) (*model.Role, error) {
	if !s.canManageCustomRoles(actor.Subject, in.Privileges) {
		return nil, apperr.Forbidden("自定义角色属于全局权限定义，需要根路径 (/) 权限委派能力且不可超出自身持有的权限集合")
	}
	roleID := strings.TrimSpace(in.ID)
	if len(roleID) < 2 || len(roleID) > 48 || strings.ContainsAny(roleID, " /\t\r\n?#%") {
		return nil, apperr.BadRequest("角色标识长度需为 2-48 字符且不含空格或特殊保留字符")
	}
	if err := validatePrivilegeList(in.Privileges); err != nil {
		return nil, err
	}
	existing, err := s.rbacRepo.FindRoleByID(ctx, roleID)
	if err != nil {
		return nil, apperr.Internal("查询角色失败", err)
	}
	if existing != nil {
		return nil, apperr.Conflict("同名角色已存在")
	}

	role := &model.Role{
		ID:         roleID,
		Comment:    strings.TrimSpace(in.Comment),
		Privileges: model.NewJSONB(dedupPrivileges(in.Privileges)),
		IsBuiltin:  false,
	}
	if err := s.rbacRepo.CreateRole(ctx, role); err != nil {
		return nil, apperr.Internal("创建自定义角色失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "role.create", "/access", role.ID, "创建自定义角色 "+role.ID, nil)
	return role, nil
}

func (s *AccessService) UpdateRole(ctx context.Context, actor Actor, roleID string, in RoleUpsertInput) (*model.Role, error) {
	role, err := s.rbacRepo.FindRoleByID(ctx, roleID)
	if err != nil {
		return nil, apperr.Internal("查询角色失败", err)
	}
	if role == nil {
		return nil, apperr.NotFound("角色")
	}
	if role.IsBuiltin {
		return nil, apperr.Forbidden("系统内置角色不允许修改")
	}
	combinedPrivs := append([]rbac.Privilege{}, role.Privileges.Data...)
	combinedPrivs = append(combinedPrivs, in.Privileges...)
	if !s.canManageCustomRoles(actor.Subject, combinedPrivs) {
		return nil, apperr.Forbidden("无权修改全局自定义角色或赋予超出自身持有的权限")
	}
	if err := validatePrivilegeList(in.Privileges); err != nil {
		return nil, err
	}

	role.Comment = strings.TrimSpace(in.Comment)
	role.Privileges = model.NewJSONB(dedupPrivileges(in.Privileges))
	if err := s.rbacRepo.SaveRole(ctx, role); err != nil {
		return nil, apperr.Internal("更新角色失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "role.update", "/access", role.ID, "更新自定义角色 "+role.ID, nil)
	return role, nil
}

func (s *AccessService) DeleteRole(ctx context.Context, actor Actor, roleID string) error {
	role, err := s.rbacRepo.FindRoleByID(ctx, roleID)
	if err != nil || role == nil {
		return apperr.NotFound("角色")
	}
	if role.IsBuiltin {
		return apperr.Forbidden("系统内置角色不允许删除")
	}
	if !s.canManageCustomRoles(actor.Subject, role.Privileges.Data) {
		return apperr.Forbidden("无权删除该全局自定义角色")
	}
	refCount, err := s.rbacRepo.CountGrantsUsingRole(ctx, roleID)
	if err != nil {
		return apperr.Internal("检查角色引用失败", err)
	}
	if refCount > 0 {
		return apperr.Conflict(fmt.Sprintf("角色 %s 仍被 %d 条路径权限引用，请先移除关联 ACL", roleID, refCount))
	}
	if err := s.rbacRepo.DeleteRole(ctx, roleID); err != nil {
		return apperr.Internal("删除角色失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "role.delete", "/access", roleID, "删除自定义角色 "+roleID, nil)
	return nil
}

// --- User Groups ---

type GroupUpsertInput struct {
	Name                 string               `json:"name"`
	Comment              string               `json:"comment"`
	DefaultQuotaTemplate *model.QuotaTemplate `json:"default_quota_template"`
	MemberUserIDs        *[]string            `json:"member_user_ids,omitempty"`
}

func (s *AccessService) ListGroups(ctx context.Context) ([]repo.GroupWithCount, error) {
	return s.rbacRepo.ListGroups(ctx)
}

func (s *AccessService) CreateGroup(ctx context.Context, actor Actor, in GroupUpsertInput) (*model.UserGroup, error) {
	name := strings.TrimSpace(in.Name)
	if len(name) < 2 || len(name) > 64 {
		return nil, apperr.BadRequest("用户组名称长度需在 2-64 字符之间")
	}
	grp := &model.UserGroup{
		Name:                 name,
		Comment:              strings.TrimSpace(in.Comment),
		DefaultQuotaTemplate: model.NewJSONB(in.DefaultQuotaTemplate),
	}
	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.rbacRepo.CreateGroup(txCtx, grp); err != nil {
			return apperr.Conflict("同名用户组已存在")
		}
		if in.MemberUserIDs != nil && len(*in.MemberUserIDs) > 0 {
			return s.rbacRepo.SetGroupMembers(txCtx, grp.ID, *in.MemberUserIDs)
		}
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "group.create", "/access/groups/"+grp.ID, grp.ID, "创建用户组 "+grp.Name, nil)
	return grp, nil
}

func (s *AccessService) UpdateGroup(ctx context.Context, actor Actor, groupID string, in GroupUpsertInput) (*model.UserGroup, error) {
	grp, err := s.rbacRepo.FindGroupByID(ctx, groupID)
	if err != nil || grp == nil {
		return nil, apperr.NotFound("用户组")
	}
	if name := strings.TrimSpace(in.Name); name != "" {
		grp.Name = name
	}
	grp.Comment = strings.TrimSpace(in.Comment)
	if in.DefaultQuotaTemplate != nil {
		grp.DefaultQuotaTemplate = model.NewJSONB(in.DefaultQuotaTemplate)
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.rbacRepo.SaveGroup(txCtx, grp); err != nil {
			return apperr.Conflict("保存用户组失败，名称可能重复")
		}
		if in.MemberUserIDs != nil {
			return s.rbacRepo.SetGroupMembers(txCtx, grp.ID, *in.MemberUserIDs)
		}
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	if in.MemberUserIDs != nil {
		s.resyncAllActiveNodes(ctx)
	}
	s.audit.Record(ctx, actor, "group.update", "/access/groups/"+grp.ID, grp.ID, "更新用户组 "+grp.Name, nil)
	return grp, nil
}

func (s *AccessService) DeleteGroup(ctx context.Context, actor Actor, groupID string) error {
	grp, err := s.rbacRepo.FindGroupByID(ctx, groupID)
	if err != nil || grp == nil {
		return apperr.NotFound("用户组")
	}
	if err := s.rbacRepo.DeleteGroup(ctx, groupID); err != nil {
		return apperr.Internal("删除用户组失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.resyncAllActiveNodes(ctx)
	s.audit.Record(ctx, actor, "group.delete", "/access", groupID, "删除用户组 "+grp.Name, nil)
	return nil
}

// --- Proxmox VE Path ACL Grants ---

type ACLGrantInput struct {
	Path        string           `json:"path" binding:"required"`
	SubjectType rbac.SubjectType `json:"subject_type" binding:"required"`
	SubjectID   string           `json:"subject_id" binding:"required"`
	RoleID      string           `json:"role_id" binding:"required"`
	Propagate   *bool            `json:"propagate"`
}

func (s *AccessService) ListACLGrants(ctx context.Context, subject rbac.Subject, pathPrefix, subjectType, subjectID string) ([]model.ACLGrant, error) {
	canGlobal := s.rbacEngine.Has(subject, "/access", rbac.PrivAccessUserAudit) ||
		s.rbacEngine.Has(subject, "/access", rbac.PrivAccessPermModify)
	if !canGlobal {
		trimmed := strings.TrimSpace(pathPrefix)
		if trimmed == "" || !s.rbacEngine.Has(subject, rbac.NormalizePath(trimmed), rbac.PrivAccessPermModify) {
			return nil, apperr.Forbidden("缺少查看该路径权限委派记录的权限")
		}
	}
	return s.rbacRepo.ListACLGrants(ctx, pathPrefix, subjectType, subjectID)
}

var validACLResourcePathRe = regexp.MustCompile(`^(/|(/[a-zA-Z0-9._-]+)+)$`)

func (s *AccessService) canManageCustomRoles(subject rbac.Subject, privs []rbac.Privilege) bool {
	if subject.IsSuperadmin && !subject.IsPrivSepToken {
		return true
	}
	if !s.rbacEngine.Has(subject, "/", rbac.PrivAccessPermModify) {
		return false
	}
	for _, p := range privs {
		if !s.rbacEngine.Has(subject, "/", p) {
			return false
		}
	}
	return true
}

func (s *AccessService) UpsertACLGrant(ctx context.Context, actor Actor, in ACLGrantInput) (*model.ACLGrant, error) {
	normPath := rbac.NormalizePath(in.Path)
	if !validACLResourcePathRe.MatchString(normPath) {
		return nil, apperr.BadRequest("资源路径格式不合法")
	}
	// Caller must hold Access.Permissions.Modify on the target path itself (delegated administration!)
	if !s.rbacEngine.Has(actor.Subject, normPath, rbac.PrivAccessPermModify) {
		return nil, apperr.Forbidden(fmt.Sprintf("缺少在资源路径 %s 上委派权限的能力 (Access.Permissions.Modify)", normPath))
	}

	subjectID := strings.TrimSpace(in.SubjectID)
	if subjectID == "" {
		return nil, apperr.BadRequest("subject_id 不能为空")
	}
	switch in.SubjectType {
	case rbac.SubjectUser:
		if u, err := s.userRepo.FindByID(ctx, subjectID); err != nil || u == nil {
			return nil, apperr.NotFound("目标用户")
		}
	case rbac.SubjectGroup:
		if g, err := s.rbacRepo.FindGroupByID(ctx, subjectID); err != nil || g == nil {
			return nil, apperr.NotFound("目标用户组")
		}
	case rbac.SubjectToken:
	default:
		return nil, apperr.BadRequest("subject_type 必须为 user、group 或 token")
	}

	role, err := s.rbacRepo.FindRoleByID(ctx, in.RoleID)
	if err != nil || role == nil {
		return nil, apperr.NotFound("角色 " + in.RoleID)
	}

	// Prevent privilege escalation: non-superadmin callers cannot delegate a role containing privileges
	// they do not themselves hold on normPath!
	if !(actor.Subject.IsSuperadmin && !actor.Subject.IsPrivSepToken) {
		for _, p := range role.Privileges.Data {
			if !s.rbacEngine.Has(actor.Subject, normPath, p) {
				return nil, apperr.Forbidden(fmt.Sprintf("禁止越权委派：您在路径 %s 上不持有角色 %s 中的权限 (%s)", normPath, role.ID, p))
			}
		}
	}

	propagate := true
	if in.Propagate != nil {
		propagate = *in.Propagate
	}

	grant := &model.ACLGrant{
		Path:        normPath,
		SubjectType: in.SubjectType,
		SubjectID:   subjectID,
		RoleID:      role.ID,
		Propagate:   propagate,
	}
	if err := s.rbacRepo.UpsertACLGrant(ctx, grant); err != nil {
		return nil, apperr.Internal("保存路径权限委派失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "acl.upsert", normPath, grant.ID,
		fmt.Sprintf("赋权 %s:%s 角色 %s @ %s", grant.SubjectType, grant.SubjectID, grant.RoleID, normPath), nil)
	return grant, nil
}

func (s *AccessService) DeleteACLGrant(ctx context.Context, actor Actor, aclID string) error {
	grant, err := s.rbacRepo.FindACLGrantByID(ctx, aclID)
	if err != nil || grant == nil {
		return apperr.NotFound("路径权限记录")
	}
	if !s.rbacEngine.Has(actor.Subject, grant.Path, rbac.PrivAccessPermModify) {
		return apperr.Forbidden("无权移除该路径上的权限记录")
	}
	if !(actor.Subject.IsSuperadmin && !actor.Subject.IsPrivSepToken) {
		if role, rErr := s.rbacRepo.FindRoleByID(ctx, grant.RoleID); rErr == nil && role != nil {
			for _, p := range role.Privileges.Data {
				if !s.rbacEngine.Has(actor.Subject, grant.Path, p) {
					return apperr.Forbidden("无权移除包含高于自身权限的路径委派记录")
				}
			}
		}
	}
	if err := s.rbacRepo.DeleteACLGrant(ctx, aclID); err != nil {
		return apperr.Internal("移除路径权限失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "acl.delete", grant.Path, aclID, "移除路径权限 "+grant.Path, nil)
	return nil
}

// --- Users & Quotas ---

type CreateUserInput struct {
	Username          string     `json:"username" binding:"required"`
	Password          string     `json:"password" binding:"required"`
	GroupIDs          []string   `json:"group_ids"`
	MaxDevices        *int       `json:"max_devices"`
	TrafficLimitBytes *int64     `json:"traffic_limit_bytes"`
	DefaultUpKbps     *int       `json:"default_up_kbps"`
	DefaultDownKbps   *int       `json:"default_down_kbps"`
	ExpiresAt         *time.Time `json:"expires_at"`
}

type UpdateUserInput struct {
	Status      *string   `json:"status"`
	NewPassword *string   `json:"new_password"`
	GroupIDs    *[]string `json:"group_ids"`
	ResetMFA    bool      `json:"reset_mfa"`
}

type UpdateQuotaInput struct {
	MaxDevices        *int       `json:"max_devices"`
	TrafficLimitBytes *int64     `json:"traffic_limit_bytes"`
	DefaultUpKbps     *int       `json:"default_up_kbps"`
	DefaultDownKbps   *int       `json:"default_down_kbps"`
	QuotaResetAt      *time.Time `json:"quota_reset_at"`
	ExpiresAt         *time.Time `json:"expires_at"`
	ClearExpiresAt    bool       `json:"clear_expires_at"`
}

func (s *AccessService) ListUsers(ctx context.Context, keyword string, pageReq repo.PageRequest) (*repo.PageResult[UserSummary], error) {
	rawPage, err := s.userRepo.ListUsers(ctx, keyword, pageReq)
	if err != nil {
		return nil, apperr.Internal("查询用户列表失败", err)
	}
	userIDs := make([]string, len(rawPage.Items))
	for i := range rawPage.Items {
		userIDs[i] = rawPage.Items[i].ID
	}
	devCounts, _ := s.peerRepo.CountByUserIDs(ctx, userIDs)
	pkCounts, _ := s.userRepo.CountPasskeysByUserIDs(ctx, userIDs)

	summaries := make([]UserSummary, len(rawPage.Items))
	for i := range rawPage.Items {
		u := &rawPage.Items[i]
		groups := u.Groups
		if groups == nil {
			groups = []model.UserGroup{}
		}
		summaries[i] = UserSummary{
			ID:           u.ID,
			Username:     u.Username,
			IsSuperadmin: u.IsSuperadmin,
			Status:       u.Status,
			MFAEnabled:   u.MFAEnabled,
			PasskeyCount: pkCounts[u.ID],
			DeviceCount:  devCounts[u.ID],
			Quota:        u.Quota,
			Groups:       groups,
			LastLoginAt:  u.LastLoginAt,
			CreatedAt:    u.CreatedAt,
		}
	}
	return &repo.PageResult[UserSummary]{
		Items:      summaries,
		Pagination: rawPage.Pagination,
	}, nil
}

func (s *AccessService) CreateUser(ctx context.Context, actor Actor, in CreateUserInput) (*UserSummary, error) {
	uname := strings.TrimSpace(in.Username)
	if len(uname) < 2 || len(uname) > 48 || strings.ContainsAny(uname, " !:\t\n") {
		return nil, apperr.BadRequest("用户名长度需在 2-48 字符之间且不能包含空格或特殊分隔符")
	}
	if len(in.Password) < 8 {
		return nil, apperr.BadRequest("初始密码至少需要 8 位字符")
	}
	if existing, _ := s.userRepo.FindByUsername(ctx, uname); existing != nil {
		return nil, apperr.Conflict("用户名已被占用")
	}

	passHash, err := crypto.HashPassword(in.Password)
	if err != nil {
		return nil, apperr.Internal("密码哈希失败", err)
	}

	// Default quota values; automatically inherit from the first assigned group's template if present.
	quota := &model.UserQuota{
		MaxDevices: 3,
	}
	for _, gid := range in.GroupIDs {
		if grp, _ := s.rbacRepo.FindGroupByID(ctx, gid); grp != nil && grp.DefaultQuotaTemplate.Data != nil {
			tpl := grp.DefaultQuotaTemplate.Data
			quota.MaxDevices = tpl.MaxDevices
			quota.TrafficLimitBytes = tpl.TrafficLimitBytes
			quota.DefaultUpKbps = tpl.DefaultUpKbps
			quota.DefaultDownKbps = tpl.DefaultDownKbps
			if tpl.ValidDays > 0 {
				exp := time.Now().UTC().AddDate(0, 0, tpl.ValidDays)
				quota.ExpiresAt = &exp
			}
			break
		}
	}

	if in.MaxDevices != nil && *in.MaxDevices >= 0 {
		quota.MaxDevices = *in.MaxDevices
	}
	if in.TrafficLimitBytes != nil && *in.TrafficLimitBytes >= 0 {
		quota.TrafficLimitBytes = *in.TrafficLimitBytes
	}
	if in.DefaultUpKbps != nil && *in.DefaultUpKbps >= 0 {
		quota.DefaultUpKbps = *in.DefaultUpKbps
	}
	if in.DefaultDownKbps != nil && *in.DefaultDownKbps >= 0 {
		quota.DefaultDownKbps = *in.DefaultDownKbps
	}
	if in.ExpiresAt != nil {
		quota.ExpiresAt = in.ExpiresAt
	}
	nextMonth := time.Now().UTC().AddDate(0, 1, 0)
	quota.QuotaResetAt = &nextMonth

	user := &model.User{
		Username:     uname,
		PasswordHash: passHash,
		Status:       model.UserStatusActive,
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.userRepo.CreateUser(txCtx, user, quota); err != nil {
			return err
		}
		if len(in.GroupIDs) > 0 {
			return s.rbacRepo.SetUserGroups(txCtx, user.ID, in.GroupIDs)
		}
		return nil
	})
	if err != nil {
		return nil, apperr.Internal("创建用户失败", err)
	}

	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.webhooks.Emit("user.created", map[string]any{"user_id": user.ID, "username": user.Username})
	s.audit.Record(ctx, actor, "user.create", "/access", user.ID, "创建用户 "+user.Username, nil)

	created, _ := s.userRepo.FindByID(ctx, user.ID)
	return s.authSvc.buildUserSummary(ctx, created)
}

func (s *AccessService) UpdateUser(ctx context.Context, actor Actor, userID string, in UpdateUserInput) (*UserSummary, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}
	if user.IsSuperadmin && !(actor.Subject.IsSuperadmin && !actor.Subject.IsPrivSepToken) {
		return nil, apperr.Forbidden("非根超级管理员禁止修改超级管理员账号")
	}
	if user.IsSuperadmin && in.Status != nil && *in.Status != model.UserStatusActive {
		return nil, apperr.Forbidden("禁止停用根超级管理员账号")
	}

	statusChangedToDisabled := false
	statusChangedToActive := false
	passwordChanged := false
	if in.Status != nil {
		switch *in.Status {
		case model.UserStatusActive, model.UserStatusDisabled:
			statusChangedToDisabled = (*in.Status == model.UserStatusDisabled && user.Status != model.UserStatusDisabled)
			statusChangedToActive = (*in.Status == model.UserStatusActive && user.Status == model.UserStatusDisabled)
			user.Status = *in.Status
		default:
			return nil, apperr.BadRequest("无效的用户状态")
		}
	}
	if in.NewPassword != nil && *in.NewPassword != "" {
		if len(*in.NewPassword) < 8 {
			return nil, apperr.BadRequest("重置密码至少需要 8 位字符")
		}
		hash, hErr := crypto.HashPassword(*in.NewPassword)
		if hErr != nil {
			return nil, apperr.BadRequest("密码格式不合法: " + hErr.Error())
		}
		user.PasswordHash = hash
		passwordChanged = true
	}
	if in.ResetMFA {
		user.MFAEnabled = false
		user.MFATOTPSecretEnc = ""
		user.MFAPendingSecretEnc = ""
		user.MFARecoveryHashes = model.NewJSONB([]string{})
		user.MFALastStepUsed = 0
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.userRepo.UpdateUser(txCtx, user); err != nil {
			return err
		}
		if in.GroupIDs != nil {
			if err := s.rbacRepo.SetUserGroups(txCtx, user.ID, *in.GroupIDs); err != nil {
				return err
			}
		}
		if statusChangedToDisabled || passwordChanged || in.ResetMFA {
			_ = s.userRepo.RevokeAllUserSessions(txCtx, user.ID)
		}
		if statusChangedToDisabled {
			_, _ = s.peerRepo.DisableAllUserPeers(txCtx, user.ID)
		} else if statusChangedToActive {
			_, _ = s.peerRepo.TransitionUserPeersStatus(txCtx, user.ID, model.PeerStatusDisabled, model.PeerStatusActive)
		}
		return nil
	})
	if err != nil {
		return nil, apperr.Internal("更新用户失败", err)
	}

	if statusChangedToActive {
		if q, qErr := s.userRepo.GetQuota(ctx, user.ID); qErr == nil && q != nil {
			s.reconcileUserSuspensionState(ctx, q)
		}
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.resyncUserNodes(ctx, user.ID)
	s.audit.Record(ctx, actor, "user.update", "/access", user.ID, "更新用户 "+user.Username, nil)

	updated, _ := s.userRepo.FindByID(ctx, user.ID)
	return s.authSvc.buildUserSummary(ctx, updated)
}

func (s *AccessService) UpdateUserQuota(ctx context.Context, actor Actor, userID string, in UpdateQuotaInput) (*model.UserQuota, error) {
	targetUser, uErr := s.userRepo.FindByID(ctx, userID)
	if uErr != nil || targetUser == nil {
		return nil, apperr.NotFound("用户")
	}
	if targetUser.IsSuperadmin && !(actor.Subject.IsSuperadmin && !actor.Subject.IsPrivSepToken) {
		return nil, apperr.Forbidden("非根超级管理员禁止修改超级管理员配额")
	}

	var updatedQuota *model.UserQuota
	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		quota, qErr := s.userRepo.GetQuotaForUpdate(txCtx, userID)
		if qErr != nil || quota == nil {
			return apperr.NotFound("用户配额记录")
		}
		if in.MaxDevices != nil && *in.MaxDevices >= 0 {
			quota.MaxDevices = *in.MaxDevices
		}
		if in.TrafficLimitBytes != nil && *in.TrafficLimitBytes >= 0 {
			quota.TrafficLimitBytes = *in.TrafficLimitBytes
		}
		if in.DefaultUpKbps != nil && *in.DefaultUpKbps >= 0 {
			quota.DefaultUpKbps = *in.DefaultUpKbps
		}
		if in.DefaultDownKbps != nil && *in.DefaultDownKbps >= 0 {
			quota.DefaultDownKbps = *in.DefaultDownKbps
		}
		if in.QuotaResetAt != nil {
			quota.QuotaResetAt = in.QuotaResetAt
		}
		if in.ClearExpiresAt {
			quota.ExpiresAt = nil
		} else if in.ExpiresAt != nil {
			quota.ExpiresAt = in.ExpiresAt
		}
		quota.UpdatedAt = time.Now().UTC()

		if err := s.userRepo.SaveQuota(txCtx, quota); err != nil {
			return apperr.Internal("更新用户配额失败", err)
		}
		updatedQuota = quota
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}

	s.reconcileUserSuspensionState(ctx, updatedQuota)
	s.resyncUserNodes(ctx, userID)
	s.audit.Record(ctx, actor, "quota.update", "/access", userID, "调整用户配额与限速策略", nil)
	return updatedQuota, nil
}

func (s *AccessService) ResetUserTraffic(ctx context.Context, actor Actor, userID string) (*model.UserQuota, error) {
	targetUser, uErr := s.userRepo.FindByID(ctx, userID)
	if uErr != nil || targetUser == nil {
		return nil, apperr.NotFound("用户")
	}
	if targetUser.IsSuperadmin && !(actor.Subject.IsSuperadmin && !actor.Subject.IsPrivSepToken) {
		return nil, apperr.Forbidden("非根超级管理员禁止重置超级管理员流量")
	}

	var updatedQuota *model.UserQuota
	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		quota, qErr := s.userRepo.GetQuotaForUpdate(txCtx, userID)
		if qErr != nil || quota == nil {
			return apperr.NotFound("用户配额记录")
		}
		quota.TrafficUsedBytes = 0
		quota.UpdatedAt = time.Now().UTC()
		if err := s.userRepo.SaveQuota(txCtx, quota); err != nil {
			return apperr.Internal("重置用户流量失败", err)
		}
		updatedQuota = quota
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}
	s.reconcileUserSuspensionState(ctx, updatedQuota)
	s.resyncUserNodes(ctx, userID)
	s.audit.Record(ctx, actor, "quota.reset_traffic", "/access", userID, "手动清零用户周期已用流量", nil)
	return updatedQuota, nil
}

// --- Redeem Codes ---

type BatchRedeemInput struct {
	Count           int        `json:"count" binding:"required"`
	BatchNote       string     `json:"batch_note"`
	AddDays         int        `json:"add_days"`
	SetMaxDevices   int        `json:"set_max_devices"`
	AddTrafficBytes int64      `json:"add_traffic_bytes"`
	JoinGroupID     *string    `json:"join_group_id"`
	MaxUses         int        `json:"max_uses"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

type BatchRedeemResult struct {
	PlainCodes []string           `json:"plain_codes"` // Returned once for sharing!
	Records    []model.RedeemCode `json:"records"`
}

func (s *AccessService) ListRedeemCodes(ctx context.Context, pageReq repo.PageRequest) (*repo.PageResult[model.RedeemCode], error) {
	return s.sysRepo.ListRedeemCodes(ctx, pageReq)
}

func (s *AccessService) CreateRedeemCodesBatch(ctx context.Context, actor Actor, in BatchRedeemInput) (*BatchRedeemResult, error) {
	if in.Count < 1 || in.Count > 200 {
		return nil, apperr.BadRequest("单次批量生成数量需在 1 到 200 之间")
	}
	if in.AddDays <= 0 && in.SetMaxDevices <= 0 && in.AddTrafficBytes <= 0 && (in.JoinGroupID == nil || *in.JoinGroupID == "") {
		return nil, apperr.BadRequest("兑换码至少需要包含延长天数、扩容设备、叠加流量或自动入组中的一项权益")
	}
	if in.JoinGroupID != nil && *in.JoinGroupID != "" {
		if grp, _ := s.rbacRepo.FindGroupByID(ctx, *in.JoinGroupID); grp == nil {
			return nil, apperr.NotFound("绑定的目标用户组")
		}
	}
	maxUses := in.MaxUses
	if maxUses < 1 {
		maxUses = 1
	}

	plainCodes := make([]string, in.Count)
	records := make([]model.RedeemCode, in.Count)
	for i := 0; i < in.Count; i++ {
		plain, err := crypto.GenerateHumanRedeemCode()
		if err != nil {
			return nil, apperr.Internal("生成随机兑换码失败", err)
		}
		hash := s.vault.HashToken(crypto.NormalizeRedeemCode(plain))
		plainCodes[i] = plain
		records[i] = model.RedeemCode{
			BatchNote:       strings.TrimSpace(in.BatchNote),
			CodeMasked:      plain[:8] + "-****-" + plain[len(plain)-4:],
			CodeHash:        hash,
			AddDays:         in.AddDays,
			SetMaxDevices:   in.SetMaxDevices,
			AddTrafficBytes: in.AddTrafficBytes,
			JoinGroupID:     in.JoinGroupID,
			MaxUses:         maxUses,
			ExpiresAt:       in.ExpiresAt,
			CreatedBy:       actor.UserID,
		}
	}

	if err := s.sysRepo.CreateRedeemCodesBatch(ctx, records); err != nil {
		return nil, apperr.Internal("批量写入兑换码失败", err)
	}
	s.audit.Record(ctx, actor, "redeem.batch_create", "/access", "", fmt.Sprintf("批量生成 %d 个兑换码", in.Count), nil)
	return &BatchRedeemResult{
		PlainCodes: plainCodes,
		Records:    records,
	}, nil
}

func (s *AccessService) DeleteRedeemCode(ctx context.Context, actor Actor, codeID string) error {
	if err := s.sysRepo.DeleteRedeemCode(ctx, codeID); err != nil {
		return apperr.Internal("删除兑换码失败", err)
	}
	s.audit.Record(ctx, actor, "redeem.delete", "/access", codeID, "删除兑换码", nil)
	return nil
}

func (s *AccessService) RedeemCodeForSelf(ctx context.Context, actor Actor, rawCode string) (*model.UserQuota, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌核销兑换码")
	}
	norm := crypto.NormalizeRedeemCode(rawCode)
	if len(norm) < 8 {
		return nil, apperr.RedeemInvalid("兑换码格式无效")
	}
	codeHash := s.vault.HashToken(norm)
	now := time.Now().UTC()

	var updatedQuota *model.UserQuota
	var joinedGroup bool

	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		code, err := s.sysRepo.LockRedeemCodeByHash(txCtx, codeHash)
		if err != nil {
			return apperr.Internal("查询兑换码失败", err)
		}
		if code == nil {
			return apperr.RedeemInvalid("兑换码不存在或输入有误")
		}
		if code.ExpiresAt != nil && !code.ExpiresAt.After(now) {
			return apperr.RedeemInvalid("该兑换码已过有效期")
		}
		if code.UsedCount >= code.MaxUses {
			return apperr.RedeemInvalid("该兑换码已被领完")
		}
		already, err := s.sysRepo.HasUserRedeemed(txCtx, code.ID, actor.UserID)
		if err != nil {
			return err
		}
		if already {
			return apperr.RedeemInvalid("当前账号已核销过该兑换码，不可重复领取")
		}

		quota, err := s.userRepo.GetQuotaForUpdate(txCtx, actor.UserID)
		if err != nil || quota == nil {
			return apperr.NotFound("用户配额记录")
		}

		if code.AddDays > 0 {
			base := now
			if quota.ExpiresAt != nil && quota.ExpiresAt.After(now) {
				base = *quota.ExpiresAt
			}
			newExp := base.AddDate(0, 0, code.AddDays)
			quota.ExpiresAt = &newExp
		}
		if code.SetMaxDevices > quota.MaxDevices {
			quota.MaxDevices = code.SetMaxDevices
		}
		if code.AddTrafficBytes > 0 {
			if quota.TrafficLimitBytes > 0 {
				quota.TrafficLimitBytes += code.AddTrafficBytes
			} else {
				quota.TrafficLimitBytes = code.AddTrafficBytes
			}
		}
		quota.UpdatedAt = now
		if err := s.userRepo.SaveQuota(txCtx, quota); err != nil {
			return err
		}

		if code.JoinGroupID != nil && *code.JoinGroupID != "" {
			if err := s.rbacRepo.AddUserToGroupIdempotent(txCtx, actor.UserID, *code.JoinGroupID); err != nil {
				return err
			}
			joinedGroup = true
		}

		if err := s.sysRepo.RecordRedemption(txCtx, code, actor.UserID); err != nil {
			return err
		}
		updatedQuota = quota
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}

	if joinedGroup {
		_ = s.authSvc.ReloadRBACEngine(ctx)
	}
	s.reconcileUserSuspensionState(ctx, updatedQuota)
	s.resyncUserNodes(ctx, actor.UserID)
	s.webhooks.Emit("redeem.used", map[string]any{"user_id": actor.UserID})
	s.audit.Record(ctx, actor, "redeem.consume", "/access", actor.UserID, "成功核销兑换码", nil)
	return updatedQuota, nil
}

// --- Internal DRY Helpers ---

func (s *AccessService) reconcileUserSuspensionState(ctx context.Context, quota *model.UserQuota) {
	if owner, err := s.userRepo.FindByID(ctx, quota.UserID); err != nil || owner == nil || owner.Status != model.UserStatusActive {
		return
	}
	now := time.Now().UTC()
	notExpired := quota.ExpiresAt == nil || quota.ExpiresAt.After(now)
	underTraffic := quota.TrafficLimitBytes == 0 || quota.TrafficUsedBytes < quota.TrafficLimitBytes

	if notExpired && underTraffic {
		_, _ = s.peerRepo.TransitionUserPeersStatus(ctx, quota.UserID, model.PeerStatusSuspendedExpired, model.PeerStatusActive)
		_, _ = s.peerRepo.TransitionUserPeersStatus(ctx, quota.UserID, model.PeerStatusSuspendedQuota, model.PeerStatusActive)
	} else if !notExpired {
		_, _ = s.peerRepo.TransitionUserPeersStatus(ctx, quota.UserID, model.PeerStatusActive, model.PeerStatusSuspendedExpired)
	} else if !underTraffic {
		_, _ = s.peerRepo.TransitionUserPeersStatus(ctx, quota.UserID, model.PeerStatusActive, model.PeerStatusSuspendedQuota)
	}
}

func (s *AccessService) resyncUserNodes(ctx context.Context, userID string) {
	peers, err := s.peerRepo.ListByUserID(ctx, userID)
	if err != nil || len(peers) == 0 {
		return
	}
	nodeSet := make(map[string]struct{})
	for _, p := range peers {
		if net, err := s.networkRepo.FindByID(ctx, p.NetworkID); err == nil && net != nil {
			nodeSet[net.NodeID] = struct{}{}
		}
	}
	for nodeID := range nodeSet {
		s.agentHub.NotifyNodeConfigChanged(ctx, nodeID)
	}
}

func (s *AccessService) resyncAllActiveNodes(ctx context.Context) {
	nets, err := s.networkRepo.ListAll(ctx)
	if err != nil {
		return
	}
	nodeSet := make(map[string]struct{})
	for _, n := range nets {
		if n.Status == model.NetworkStatusActive {
			nodeSet[n.NodeID] = struct{}{}
		}
	}
	for nid := range nodeSet {
		s.agentHub.NotifyNodeConfigChanged(ctx, nid)
	}
}

func validatePrivilegeList(privs []rbac.Privilege) error {
	for _, p := range privs {
		if !rbac.IsValidPrivilege(p) {
			return apperr.BadRequest("未知的原子权限标识: " + string(p))
		}
	}
	return nil
}

func dedupPrivileges(privs []rbac.Privilege) []rbac.Privilege {
	return rbac.NewPrivilegeSet(privs...).SortedSlice()
}
