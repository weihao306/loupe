package vulndb

import (
	"context"
	"fmt"
	"time"

	applog "loupe/internal/logger"

	gormlogger "gorm.io/gorm/logger"
)

// gormLoggerAdapter 实现 gorm 的 logger.Interface，
// 并将日志转发到项目统一的 slog 封装（internal/logger）。
//
// 设计目标：
//   - Error 级别仍然可以在终端看到（由 slog 配置决定）
//   - 慢查询(>= SlowThreshold) 通过 applog.WarnCtx 写入统一日志文件
//   - 默认不打印全部 SQL，只存储压缩后的 SQL 片段，避免泄露敏感信息

type gormLoggerAdapter struct {
	logLevel      gormlogger.LogLevel
	slowThreshold time.Duration
}

// newGormLoggerAdapter 创建一个新的适配器实例。
func newGormLoggerAdapter(level gormlogger.LogLevel, slowThreshold time.Duration) *gormLoggerAdapter {
	return &gormLoggerAdapter{
		logLevel:      level,
		slowThreshold: slowThreshold,
	}
}

// LogMode 实现 gormlogger.Interface，用于切换日志级别。
func (l *gormLoggerAdapter) LogMode(level gormlogger.LogLevel) gormlogger.Interface {
	clone := *l
	clone.logLevel = level
	return &clone
}

// Info 实现 gormlogger.Interface.Info。
func (l *gormLoggerAdapter) Info(ctx context.Context, msg string, data ...interface{}) {
	if l.logLevel < gormlogger.Info {
		return
	}
	applog.InfoCtx(ctx, fmt.Sprintf(msg, data...))
}

// Warn 实现 gormlogger.Interface.Warn。
func (l *gormLoggerAdapter) Warn(ctx context.Context, msg string, data ...interface{}) {
	if l.logLevel < gormlogger.Warn {
		return
	}
	applog.WarnCtx(ctx, fmt.Sprintf(msg, data...))
}

// Error 实现 gormlogger.Interface.Error。
func (l *gormLoggerAdapter) Error(ctx context.Context, msg string, data ...interface{}) {
	if l.logLevel < gormlogger.Error {
		return
	}
	applog.ErrorCtx(ctx, fmt.Sprintf(msg, data...))
}

// compressSQL 对 SQL 做简单压缩，避免整段长 SQL 写入日志。
func compressSQL(sql string) string {
	const maxLen = 200
	if len(sql) <= maxLen {
		return sql
	}
	return sql[:maxLen] + "..." // 仅保留前缀
}

// Trace 实现 gormlogger.Interface.Trace：统一处理正常 SQL、慢查询和错误。
func (l *gormLoggerAdapter) Trace(ctx context.Context, begin time.Time, fc func() (string, int64), err error) {
	// 若当前级别低于 Info，直接忽略所有 Trace
	if l.logLevel <= gormlogger.Silent {
		return
	}

	elapsed := time.Since(begin)
	sql, rows := fc()

	// 1) SQL 执行报错：按 Error 级别记录，终端可见（由 slog 决定输出到哪里）
	if err != nil && l.logLevel >= gormlogger.Error {
		applog.ErrorCtx(ctx,
			"gorm sql error",
			"elapsed", elapsed.String(),
			"rows", rows,
			"sql", compressSQL(sql),
			"err", err,
		)
		return
	}

	// 2) 慢查询：Warn 级别，仅写入统一日志（internal/logger 已经把 Warn 级别落盘）
	if l.slowThreshold > 0 && elapsed >= l.slowThreshold && l.logLevel >= gormlogger.Warn {
		applog.WarnCtx(ctx,
			"gorm slow sql",
			"elapsed", elapsed.String(),
			"rows", rows,
			"sql", compressSQL(sql),
		)
		return
	}

	// 3) 普通 SQL：默认不打印，避免日志过多；如需调试可临时打开
	if false { // 如需调试 SQL，将 false 改为 l.logLevel >= gormlogger.Info
		applog.InfoCtx(ctx,
			"gorm sql",
			"elapsed", elapsed.String(),
			"rows", rows,
			"sql", compressSQL(sql),
		)
	}
}
