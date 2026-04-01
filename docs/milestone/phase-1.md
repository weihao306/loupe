## 阶段 1

### 目标

从公开漏洞源（如 NVD/OSV/Alpine 安全公告）拉取数据，清洗归一化后落地本地 SQLite，并提供与 `inventory` 模型兼容的查询接口，为后续漏洞匹配提供基础数据源。

### 范围

**范围内：**
- 选择 1–2 个主数据源（如 NVD、OSV、Alpine）；
- 实现 HTTP 拉取与本地缓存机制（ETag/Last-Modified 或时间戳）；
- 设计 SQLite schema，覆盖：
  - 漏洞信息（ID、描述、严重等级、CWE 等）；
  - 受影响包（包名、版本约束、生态类型，如 apk）；
  - 受影响 OS/发行版范围；
- 提供基础读写接口：初始化、迁移、导入/更新、按包名+版本查询。

**不在范围内：**
- 不实现复杂版本约束解析（仅满足 Alpine/apk 最小需求）；
- 不整合镜像扫描入口，`loupe packages` 仍只输出包清单；
- 不做 UI 展示，仅提供数据与查询 API；
- 不支持多 DB 后端，仅单文件 SQLite。

### 验收标准

- 提供 CLI 子命令：
  - `loupe vulndb init -d /path/to/vuln.db`：初始化 SQLite schema；
  - `loupe vulndb fetch --source alpine -d /path/to/vuln.db`：拉取并导入漏洞数据；
  - `loupe vulndb stats -d /path/to/vuln.db`：输出漏洞条目与受影响包条目统计。
- 至少从一个 Alpine 相关数据源成功导入数据，满足：
  - DB 中有若干 CVE 级别漏洞记录；
  - 每条包含：漏洞 ID、来源、概要、严重等级、时间信息；
  - 对 Alpine 包记录：包名、版本约束（如 `<= 2.12.3-r0`）、修复版本（如有）、所属仓库（`main`/`community` 等）。
- 提供 Go 层查询 API：
  - 给定包名、版本、生态（apk）、OS family（alpine），能查出“可能受影响”的漏洞列表（粗筛）。
- 常见错误（网络超时、数据源格式变化、SQLite 文件不可写/schema 不兼容）有清晰错误信息。

### 技术路径

- [`internal/fetcher/`](internal/fetcher/fetcher.go:1)
  - 定义统一数据源接口与类型：
    - `SourceID`、`Fetcher`、`RawAdvisory`、`Options` 等；
  - 实现 Alpine / NVD 等 fetcher，负责 HTTP 拉取、增量控制、本地缓存。
- [`internal/vulndb/`](internal/vulndb/types.go:1)
  - 定义归一化模型：
    - `Vulnerability`、`AffectedPackage`；
  - 设计 SQLite schema 与迁移逻辑；
  - 提供插入/更新、查询 API。
- [`internal/matcher/`](internal/matcher/.gitkeep)
  - 预先定义包标识、版本约束等基础类型接口，为后续匹配阶段预留契约。
- [`internal/app/`](internal/app/vulndb.go:1)
  - 新增 `VulnDBService`：编排 fetcher 与 vulndb 写入、统计。
- [`cmd/`](cmd/vulndb.go:1)
  - 新增 `vulndb` CLI 子命令入口与参数解析。

### 详细子任务

#### 1. 数据源与抽象接口

- 梳理数据源优先级：
  - 优先 NVD/OSV 等综合 CVE 源；
  - 次选 Alpine 官方安全公告或可信镜像源（JSON/YAML）。
- 在 [`internal/fetcher`](internal/fetcher/fetcher.go:1) 中定义：
  - `type SourceID string`（如 `"alpine"`、`"nvd"`、`"osv"`）；
  - `type Fetcher interface { Fetch(ctx context.Context, opt Options) ([]RawAdvisory, error) }`；
  - `type RawAdvisory struct { Source SourceID; Payload []byte; Metadata map[string]string }`；
  - `Options` 包含 `Since`、`ETag`、`LastModified` 等。
- 实现 `AlpineFetcher`（[`internal/fetcher/alpine.go`](internal/fetcher/alpine.go:1)）：
  - 注入基础 URL；
  - 支持按版本分支拉取（如 `v3.18`），阶段 1 可硬编码少数分支。

#### 2. 归一化模型与解析

- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:1) 中设计模型：
  - `Vulnerability`：ID、Source、Summary、Severity、CWE、References、PublishedAt、ModifiedAt；
  - `AffectedPackage`：VulnID、PackageName、Ecosystem、VersionConstraint、FixedVersion、OSFamily、OSVersion、Repository。
- 保证：
  - `Ecosystem` 对齐 `inventory.Package.Type`（如 `apk`）；
  - `OSFamily` 对齐 `inventory.OS.Family`（如 `alpine`）。
- 为每类数据源实现解析器（可在 `fetcher` 或 `vulndb` 下）：
  - 如 `AlpineParser`：`Parse(raw RawAdvisory) ([]Vulnerability, []AffectedPackage, error)`；
  - 将源格式映射到统一模型。

#### 3. SQLite schema 与迁移

- 设计表结构（[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1)）：
  - `vulnerabilities`：
    - `id`、`source`、`summary`、`severity`、`cwe`、`references`、`published_at`、`modified_at`；
  - `affected_packages`：
    - `id`、`vuln_id`、`package_name`、`ecosystem`、`version_constraint`、`fixed_version`、`os_family`、`os_version`、`repository`；
    - `UNIQUE(vuln_id, package_name, ecosystem, os_family, os_version, repository)`。
- 添加必要索引：
  - `package_name`、`os_family + os_version` 等。
- 实现：
  - `Open(dbPath string) (*DB, error)`；
  - `(db *DB) Migrate(ctx context.Context) error`；
  - `schema_version` 表保留升级空间。

#### 4. 导入/更新

- 在 [`internal/vulndb`](internal/vulndb/util.go:1) 中实现：
  - `UpsertVulnerabilities(ctx context.Context, vulns []Vulnerability, pkgs []AffectedPackage) error`：
    - 使用事务；
    - 先 upsert `vulnerabilities`，再 upsert `affected_packages`（利用 UNIQUE 去重）。
- 同一漏洞来自不同源的处理：
  - 可先简单保留多条记录（不同 `source`）；
  - 或定义 `source` 优先级（如 Alpine > NVD），覆盖部分字段。

#### 5. 查询接口与 matcher 契约

- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:107) 中定义：
  - `PackageKey`：`PackageName`、`PackageVersion`、`OSFamily`、`OSVersion`；
  - `MatchedVuln`：包含 `Vulnerability` 与 `AffectedPackage`。
- 查询函数：
  - `FindVulnsForPackage(ctx context.Context, pkg PackageKey) ([]MatchedVuln, error)`。
- 版本约束最小实现：
  - 空约束视为“所有版本受影响”；
  - 支持 `<=`、`<`、`>=`、`>`、`=` 前缀；
  - 基于字符串拆分处理 `version + -r` 修订号；
  - 无法解析时保守返回“可能匹配”。
- 在 [`internal/matcher`](internal/matcher/.gitkeep:1) 预定义版本比较接口，供 `vulndb` 调用。

#### 6. CLI 与 app 编排

- 在 [`cmd/vulndb.go`](cmd/vulndb.go:1) 中新增：
  - `loupe vulndb init`：`-d` 指定 DB，调用 `VulnDBService.Init`；
  - `loupe vulndb fetch`：`--source`、`-d`、`--since`（可占位），调用 `FetchAndImport`；
  - `loupe vulndb stats`：`-d`，输出记录数与按 source 统计信息。
- 在 [`internal/app/vulndb.go`](internal/app/vulndb.go:1) 中实现 `VulnDBService`：
  - 封装 `Init`、`FetchAndImport`、`Stats`；
  - 注入 `Fetchers`、Parser、`vulndb.DB`、Logger。

#### 7. 错误与日志

- 错误分类：
  - 网络：DNS 失败、超时等 → 提示检查网络/代理；
  - 数据源格式：JSON/YAML 解析失败 → 日志输出 URL 与错误简要，提示“数据源格式可能更新”；
  - 数据库：文件不可写、锁冲突、schema 不兼容 → 统一包装为 `vulndb` 错误，在 CLI 层输出友好信息。
- 日志实践（使用 `internal/logger`）：
  - fetch：输出“已拉取 X 条记录”；
  - 导入：输出“新增 N 条、更新 M 条”。

#### 8. 测试与示例

- 在 `testdata/vulndb/` 下放置：
  - `alpine-sample.json`（或 YAML）示例数据；
  - 可选 `schema-fixture.db` 只读测试库。
- 单测：
  - fetcher：基于 `httptest.Server` 模拟数据源，验证拉取逻辑；
  - parser：对示例 JSON/YAML 验证解析结果；
  - vulndb：验证迁移、Upsert 去重逻辑、`FindVulnsForPackage` 查询与版本过滤。
- 端到端：
  - 使用静态 Alpine 样本源：
    - `loupe vulndb init -d testdata/vuln-test.db`；
    - `loupe vulndb fetch --source alpine -d testdata/vuln-test.db`；
    - 在测试中打开 `vuln-test.db`，调用 `FindVulnsForPackage` 验证某包可查到预期漏洞。

### 阶段内里程碑

- **M0：本地样本数据链路**
  - 使用本地静态 JSON 作为“数据源”；
  - 实现基础 parser、SQLite schema 与 Upsert；
  - CLI 支持 `vulndb init` 与 `vulndb fetch --source mock` 完成本地导入。

- **M1：接入真实 Alpine 数据源**
  - 实现 `AlpineFetcher` 与解析器；
  - 导入真实数据并通过 `stats` 验证条目量；
  - 实现 `FindVulnsForPackage`，支持简单版本约束过滤。

- **M2：健壮性与查询扩展**
  - 增强错误处理与日志；
  - 为高频查询字段添加索引；
  - 优化版本比较逻辑，使 Alpine 场景下匹配更准确；
  - 完成 matcher 接口契约定义，为扫描阶段做准备。