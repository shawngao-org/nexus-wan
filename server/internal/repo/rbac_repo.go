package repo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type RBACRepo struct {
	store *Store
}

func NewRBACRepo(store *Store) *RBACRepo {
	return &RBACRepo{store: store}
}

// --- Roles ---

func (r *RBACRepo) UpsertBuiltinRoles(ctx context.Context, defs []rbac.RoleDefinition) error {
	now := time.Now().UTC()
	for _, def := range defs {
		role := model.Role{
			ID:         def.ID,
			Comment:    def.Comment,
			Privileges: model.NewJSONB(def.Privileges),
			IsBuiltin:  true,
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		err := r.store.DB(ctx).Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"comment", "privileges", "is_builtin", "updated_at"}),
		}).Create(&role).Error
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *RBACRepo) ListRoles(ctx context.Context) ([]model.Role, error) {
	var roles []model.Role
	err := r.store.DB(ctx).Order("is_builtin DESC, id ASC").Find(&roles).Error
	return roles, err
}

func (r *RBACRepo) FindRoleByID(ctx context.Context, id string) (*model.Role, error) {
	var role model.Role
	err := r.store.DB(ctx).First(&role, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &role, err
}

func (r *RBACRepo) CreateRole(ctx context.Context, role *model.Role) error {
	return r.store.DB(ctx).Create(role).Error
}

func (r *RBACRepo) SaveRole(ctx context.Context, role *model.Role) error {
	return r.store.DB(ctx).Save(role).Error
}

func (r *RBACRepo) CountGrantsUsingRole(ctx context.Context, roleID string) (int64, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.ACLGrant{}).Where("role_id = ?", roleID).Count(&count).Error
	return count, err
}

func (r *RBACRepo) DeleteRole(ctx context.Context, roleID string) error {
	return r.store.DB(ctx).Where("id = ? AND is_builtin = false", roleID).Delete(&model.Role{}).Error
}

// --- User Groups ---

type GroupWithCount struct {
	model.UserGroup
	MemberCount int64 `json:"member_count"`
}

func (r *RBACRepo) ListGroups(ctx context.Context) ([]GroupWithCount, error) {
	var groups []model.UserGroup
	if err := r.store.DB(ctx).Order("name ASC").Find(&groups).Error; err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return []GroupWithCount{}, nil
	}

	type countRow struct {
		GroupID string
		Cnt     int64
	}
	var counts []countRow
	if err := r.store.DB(ctx).Model(&model.UserGroupMember{}).
		Select("group_id, COUNT(*) AS cnt").
		Group("group_id").
		Scan(&counts).Error; err != nil {
		return nil, err
	}

	countMap := make(map[string]int64, len(counts))
	for _, c := range counts {
		countMap[c.GroupID] = c.Cnt
	}

	out := make([]GroupWithCount, len(groups))
	for i, g := range groups {
		out[i] = GroupWithCount{
			UserGroup:   g,
			MemberCount: countMap[g.ID],
		}
	}
	return out, nil
}

func (r *RBACRepo) FindGroupByID(ctx context.Context, id string) (*model.UserGroup, error) {
	var g model.UserGroup
	err := r.store.DB(ctx).First(&g, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &g, err
}

func (r *RBACRepo) CreateGroup(ctx context.Context, g *model.UserGroup) error {
	return r.store.DB(ctx).Create(g).Error
}

func (r *RBACRepo) SaveGroup(ctx context.Context, g *model.UserGroup) error {
	return r.store.DB(ctx).Save(g).Error
}

func (r *RBACRepo) DeleteGroup(ctx context.Context, groupID string) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := r.store.DB(txCtx).Where("group_id = ?", groupID).Delete(&model.UserGroupMember{}).Error; err != nil {
			return err
		}
		if err := r.store.DB(txCtx).Where("subject_type = ? AND subject_id = ?", rbac.SubjectGroup, groupID).Delete(&model.ACLGrant{}).Error; err != nil {
			return err
		}
		return r.store.DB(txCtx).Where("id = ?", groupID).Delete(&model.UserGroup{}).Error
	})
}

func (r *RBACRepo) SetUserGroups(ctx context.Context, userID string, groupIDs []string) error {
	return r.replaceGroupMemberships(ctx, "user_id = ?", userID, groupIDs, func(gid string, now time.Time) model.UserGroupMember {
		return model.UserGroupMember{GroupID: gid, UserID: userID, CreatedAt: now}
	})
}

func (r *RBACRepo) SetGroupMembers(ctx context.Context, groupID string, userIDs []string) error {
	return r.replaceGroupMemberships(ctx, "group_id = ?", groupID, userIDs, func(uid string, now time.Time) model.UserGroupMember {
		return model.UserGroupMember{GroupID: groupID, UserID: uid, CreatedAt: now}
	})
}

func (r *RBACRepo) replaceGroupMemberships(
	ctx context.Context,
	whereClause string,
	ownerID string,
	targetIDs []string,
	buildRow func(targetID string, now time.Time) model.UserGroupMember,
) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := r.store.DB(txCtx).Where(whereClause, ownerID).Delete(&model.UserGroupMember{}).Error; err != nil {
			return err
		}
		if len(targetIDs) == 0 {
			return nil
		}
		now := time.Now().UTC()
		members := make([]model.UserGroupMember, 0, len(targetIDs))
		seen := make(map[string]struct{}, len(targetIDs))
		for _, tid := range targetIDs {
			tid = strings.TrimSpace(tid)
			if tid == "" {
				continue
			}
			if _, dup := seen[tid]; dup {
				continue
			}
			seen[tid] = struct{}{}
			members = append(members, buildRow(tid, now))
		}
		if len(members) == 0 {
			return nil
		}
		return r.store.DB(txCtx).Create(&members).Error
	})
}

func (r *RBACRepo) AddUserToGroupIdempotent(ctx context.Context, userID, groupID string) error {
	m := model.UserGroupMember{
		GroupID:   groupID,
		UserID:    userID,
		CreatedAt: time.Now().UTC(),
	}
	return r.store.DB(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&m).Error
}

func (r *RBACRepo) ListGroupMemberIDs(ctx context.Context, groupID string) ([]string, error) {
	var ids []string
	err := r.store.DB(ctx).Model(&model.UserGroupMember{}).Where("group_id = ?", groupID).Pluck("user_id", &ids).Error
	return ids, err
}

// --- Path ACL Grants ---

func (r *RBACRepo) ListACLGrants(ctx context.Context, pathPrefix string, subjectType string, subjectID string) ([]model.ACLGrant, error) {
	q := r.store.DB(ctx).Model(&model.ACLGrant{})
	if p := strings.TrimSpace(pathPrefix); p != "" {
		norm := rbac.NormalizePath(p)
		if norm != "/" {
			q = q.Where("path = ? OR path LIKE ? ESCAPE '\\'", norm, EscapeLikePattern(norm)+"/%")
		}
	}
	if st := strings.TrimSpace(subjectType); st != "" {
		q = q.Where("subject_type = ?", st)
	}
	if sid := strings.TrimSpace(subjectID); sid != "" {
		q = q.Where("subject_id = ?", sid)
	}
	var grants []model.ACLGrant
	err := q.Order("path ASC, subject_type ASC").Find(&grants).Error
	return grants, err
}

func (r *RBACRepo) FindACLGrantByID(ctx context.Context, id string) (*model.ACLGrant, error) {
	var g model.ACLGrant
	err := r.store.DB(ctx).First(&g, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &g, err
}

func (r *RBACRepo) UpsertACLGrant(ctx context.Context, grant *model.ACLGrant) error {
	grant.Path = rbac.NormalizePath(grant.Path)
	return r.store.DB(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "path"}, {Name: "subject_type"}, {Name: "subject_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"role_id", "propagate", "updated_at"}),
	}).Create(grant).Error
}

func (r *RBACRepo) DeleteACLGrant(ctx context.Context, id string) error {
	return r.store.DB(ctx).Where("id = ?", id).Delete(&model.ACLGrant{}).Error
}

func (r *RBACRepo) DeleteACLGrantsByPathPrefix(ctx context.Context, basePath string) error {
	norm := rbac.NormalizePath(basePath)
	return r.store.DB(ctx).Where("path = ? OR path LIKE ? ESCAPE '\\'", norm, EscapeLikePattern(norm)+"/%").Delete(&model.ACLGrant{}).Error
}

func (r *RBACRepo) DeleteACLGrantsBySubject(ctx context.Context, subjectType rbac.SubjectType, subjectID string) error {
	return r.store.DB(ctx).Where("subject_type = ? AND subject_id = ?", subjectType, subjectID).Delete(&model.ACLGrant{}).Error
}

// LoadEngineSnapshot reads all roles, user-group memberships, and ACL grants for atomic rbac.Engine reload.
func (r *RBACRepo) LoadEngineSnapshot(ctx context.Context) ([]rbac.RoleDefinition, map[string][]string, []rbac.GrantEntry, error) {
	roles, err := r.ListRoles(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	roleDefs := make([]rbac.RoleDefinition, len(roles))
	for i, rl := range roles {
		roleDefs[i] = rbac.RoleDefinition{
			ID:         rl.ID,
			Comment:    rl.Comment,
			Privileges: rl.Privileges.Data,
			IsBuiltin:  rl.IsBuiltin,
		}
	}

	var memberships []model.UserGroupMember
	if err := r.store.DB(ctx).Find(&memberships).Error; err != nil {
		return nil, nil, nil, err
	}
	userGroups := make(map[string][]string)
	for _, m := range memberships {
		userGroups[m.UserID] = append(userGroups[m.UserID], m.GroupID)
	}

	var rawGrants []model.ACLGrant
	if err := r.store.DB(ctx).Find(&rawGrants).Error; err != nil {
		return nil, nil, nil, err
	}
	grantEntries := make([]rbac.GrantEntry, len(rawGrants))
	for i, g := range rawGrants {
		grantEntries[i] = rbac.GrantEntry{
			Path:        g.Path,
			SubjectType: g.SubjectType,
			SubjectID:   g.SubjectID,
			RoleID:      g.RoleID,
			Propagate:   g.Propagate,
		}
	}

	return roleDefs, userGroups, grantEntries, nil
}
