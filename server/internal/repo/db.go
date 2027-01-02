package repo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

type txCtxKey struct{}

// Store wraps the GORM database connection pool (PostgreSQL 17 in production, pure-Go SQLite in local dev/preview)
// and provides context-propagated transactions.
type Store struct {
	db *gorm.DB
}

func OpenPostgres(dsn string) (*Store, error) {
	gormCfg := &gorm.Config{
		Logger:                 gormlogger.Default.LogMode(gormlogger.Silent),
		SkipDefaultTransaction: true,
		PrepareStmt:            true,
	}

	trimmed := strings.TrimSpace(dsn)
	if strings.HasPrefix(trimmed, "sqlite://") {
		rawPath := strings.TrimPrefix(trimmed, "sqlite://")
		filePart := rawPath
		if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
			filePart = rawPath[:idx]
		}
		if filePart != "" && filePart != ":memory:" {
			if dir := filepath.Dir(filePart); dir != "" && dir != "." {
				_ = os.MkdirAll(dir, 0o755)
			}
		}
		sqliteDSN := rawPath
		if !strings.Contains(sqliteDSN, "?") {
			sqliteDSN += "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
		}
		db, err := gorm.Open(sqlite.Open(sqliteDSN), gormCfg)
		if err != nil {
			return nil, fmt.Errorf("connect sqlite dev store: %w", err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			return nil, fmt.Errorf("unwrap sqlite sql.DB: %w", err)
		}
		sqlDB.SetMaxOpenConns(1)
		return &Store{db: db}, nil
	}

	db, err := gorm.Open(postgres.Open(trimmed), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("unwrap sql.DB: %w", err)
	}
	sqlDB.SetMaxOpenConns(40)
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)

	return &Store{db: db}, nil
}

func (s *Store) AutoMigrate() error {
	return s.db.AutoMigrate(model.AllModels()...)
}

func (s *Store) Ping(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

func (s *Store) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// DB returns the active transaction *gorm.DB from ctx if inside WithinTx, otherwise the root pool bound to ctx.
func (s *Store) DB(ctx context.Context) *gorm.DB {
	if ctx != nil {
		if tx, ok := ctx.Value(txCtxKey{}).(*gorm.DB); ok && tx != nil {
			return tx.WithContext(ctx)
		}
	}
	return s.db.WithContext(ctx)
}

// WithinTx runs fn inside an atomic database transaction, nesting cleanly if ctx already holds a transaction.
func (s *Store) WithinTx(ctx context.Context, fn func(txCtx context.Context) error) error {
	if ctx != nil {
		if existing, ok := ctx.Value(txCtxKey{}).(*gorm.DB); ok && existing != nil {
			return fn(ctx)
		}
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		txCtx := context.WithValue(ctx, txCtxKey{}, tx)
		return fn(txCtx)
	})
}

// ============================================================================
// Reusable Pagination Helpers (Strict DRY)
// ============================================================================

type PageRequest struct {
	Page     int
	PageSize int
}

func (p PageRequest) Normalize() (page int, pageSize int, offset int) {
	page = p.Page
	if page < 1 {
		page = 1
	}
	pageSize = p.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	offset = (page - 1) * pageSize
	return page, pageSize, offset
}

type PaginationMeta struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"page_size"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"total_pages"`
}

type PageResult[T any] struct {
	Items      []T            `json:"items"`
	Pagination PaginationMeta `json:"pagination"`
}

// Paginate executes a count query + paginated fetch on any GORM query builder without duplicating offset/count boilerplate.
func Paginate[T any](query *gorm.DB, req PageRequest, orderClause string) (*PageResult[T], error) {
	page, pageSize, offset := req.Normalize()

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, err
	}

	items := make([]T, 0)
	q := query
	if orderClause != "" {
		q = q.Order(orderClause)
	}
	if err := q.Limit(pageSize).Offset(offset).Find(&items).Error; err != nil {
		return nil, err
	}

	totalPages := 0
	if total > 0 {
		totalPages = int(math.Ceil(float64(total) / float64(pageSize)))
	}

	return &PageResult[T]{
		Items: items,
		Pagination: PaginationMeta{
			Page:       page,
			PageSize:   pageSize,
			Total:      total,
			TotalPages: totalPages,
		},
	}, nil
}

var sqlLikeReplacer = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// EscapeLikePattern escapes SQL LIKE wildcard characters (%, _, \) for safe prefix/substring queries with ESCAPE '\'.
func EscapeLikePattern(s string) string {
	return sqlLikeReplacer.Replace(s)
}

// IsUniqueViolation detects PostgreSQL (SQLSTATE 23505), SQLite, and GORM unique-constraint violations
// so genuine DB connection/IO failures are never masked as HTTP 409 Conflict.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "23505") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "unique constraint")
}
