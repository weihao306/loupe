# 开发计划

## 阶段 0

### 目标

基于本地单个 Alpine OCI 镜像 tar，解析 OS 与已安装软件包信息，并以统一结构输出（JSON/表格），为后续漏洞扫描复用。

### 范围

**范围内：**
- 输入：本地单个 Alpine rootfs OCI 镜像 tar。
- 输出：包含 OS 与已安装包的软件包清单，至少支持 JSON 和表格输出。

**不在范围内：**
- 不从远程 registry 拉取镜像。
- 不集成漏洞数据库与匹配逻辑。
- 不做性能优化和缓存等高级特性。

### 验收标准

- 命令行：`loupe package -i /path/to/alpine.tar -o json` 能稳定运行，无 panic 或明显错误日志。
- 对典型 Alpine 镜像能识别：
  - OS 名称、版本等基本信息；
  - 若干已安装包（名称、版本、arch、来源仓库等）。
- 对异常输入（文件不存在、非 tar、layer 结构异常）有清晰错误信息。

### 技术路径

按现有目录分层实现：

- [`cmd/`](cmd/main.go)
  - 新增 `package` 子命令，负责参数解析与调用 app 层。
- [`internal/provider/`](internal/provider/.gitkeep)
  - 基于 OCI tar 的 `ImageProvider`：解析 manifest/config/layers，提供 `ListLayers`、`OpenLayer` 等接口。
- [`internal/extract/`](internal/extract/.gitkeep)
  - 在 provider 之上重建文件系统视图，至少支持读取 `etc/os-release`、`lib/apk/db/installed`。
- [`internal/analyzer/`](internal/analyzer/.gitkeep)
  - OS analyzer：识别 Alpine 及版本；
  - apk analyzer：解析 `lib/apk/db/installed` 得到包清单。
- [`internal/inventory/`](internal/inventory/.gitkeep)
  - 定义 OS / Package 统一模型；
  - 提供从 analyzer 结果构建 `Inventory` 的转换逻辑。
- [`internal/report/`](internal/report/.gitkeep)
  - 基于 `Inventory` 实现 JSON / 表格输出。
- [`internal/app/`](internal/app/.gitkeep)
  - 串联 provider → extract → analyzer → inventory → report。

### 详细子任务

#### 1. CLI 设计

- 命令：
  - `loupe package`：构建软件包清单。
- 参数：
  - `-i, --input`：必选，OCI tar 路径；
  - `-o, --output`：可选，`table`/`json`，默认 `table`；
  - `--os-only`：可选，仅输出 OS 信息。
- 在 [`cmd/main.go`](cmd/main.go:1) 中集成，解析参数并构造 `app.PackagesRequest`。

#### 2. provider：OCI tar 读取

- 在 [`internal/provider`](internal/provider/image.go:1) 定义：
  - `ImageProvider`：`ListLayers`、`OpenLayer` 等；
  - `LayerReader`：对单个 layer tar 的遍历与文件读取。
- 实现 tar provider：
  - 从本地路径打开 tar；
  - 支持标准 OCI layout（`manifest.json` 或 `oci-layout` + `index.json`）；
  - 能按顺序访问 rootfs layers。
- 阶段 0 仅支持：
  - 单架构、单 manifest 场景；
  - 能读取 rootfs 关键元信息文件即可。

#### 3. extract：FS 视图与关键文件

- 在 [`internal/extract`](internal/extract/fsview.go:1) 定义：
  - `FSView` 接口，支持按路径读取“合成后”的文件内容。
- 按 layer 顺序合成：
  - 普通文件/目录覆盖；
  - whiteout 处理可简化或留 TODO。
- 提供高层 API：
  - 读取 OS 识别文件（`/etc/os-release`、`/etc/alpine-release`）；
  - 读取 apk 包数据库（`/lib/apk/db/installed`）。

#### 4. analyzer：OS 与软件包

- 在 [`internal/analyzer`](internal/analyzer/types.go:1) 中：
  - 定义 `OSInfo` 等基础结构。
- OS analyzer（[`internal/analyzer/alpine/os.go`](internal/analyzer/alpine/os.go:1)）：
  - 解析 `/etc/os-release`、`/etc/alpine-release`，提取 `ID`、`VERSION_ID` 等。
- apk analyzer（[`internal/analyzer/alpine/package.go`](internal/analyzer/alpine/package.go:1)）：
  - 解析 `installed` 文件，提取包名、版本、arch、来源仓库等；
  - 返回包结构列表。
- 输出对接 inventory 模型。

#### 5. inventory：统一模型与构建

- 在 [`internal/inventory`](internal/inventory/types.go:1) 中定义：
  - `OS`：name、version、family、id_like 等；
  - `Package`：name、version、arch、type（apk）、source、layerID（可选）等；
  - `Inventory`：包含一个 OS 与多个 Package。
- 在 [`internal/inventory/builder.go`](internal/inventory/builder.go:1) 中实现：
  - `BuildInventory(fsView)`：依赖 OS analyzer 与 apk analyzer 构建 `Inventory`。

#### 6. report：输出格式

- 在 [`internal/report/json.go`](internal/report/json.go:1) 中：
  - `RenderJSON(inventory.Inventory, io.Writer)`：稳定字段命名。
- 在 [`internal/report/table.go`](internal/report/table.go:1) 中：
  - `RenderTable(inventory.Inventory, io.Writer)`：
    - 使用标准库输出简易表格；
    - 列示例：name、version、arch、type、source。
- 在 [`internal/report/report.go`](internal/report/report.go:1) 中：
  - 定义 `Renderer` 接口及 JSON/table 渲染选择逻辑。

#### 7. app：流程编排

- 在 [`internal/app/package.go`](internal/app/package.go:1) 中新增 `PackagesService`：
  - 创建 tar provider；
  - 构建 FS 视图；
  - 构建 inventory；
  - 调用 report 输出。
- 统一错误处理与日志：
  - 输入文件不存在/不可读；
  - tar 格式异常；
  - 未识别到支持的 OS；
  - 未解析到任何包（记录 warning）。
- `cmd` 层只做参数解析与调用 app，业务逻辑封装在 internal。

#### 8. 测试与示例

- 在 `testdata/` 准备简单 Alpine 镜像 tar。
- 单元测试：
  - provider：给定小型 tar，验证 layer 与关键文件访问；
  - analyzer：针对虚构 `os-release`、`installed` 内容验证解析；
  - inventory：验证聚合结果结构。
- 端到端测试：
  - `loupe packages -i testdata/alpine.tar -o json`，校验输出结构与关键字段。

### 阶段内里程碑

- **M0：最小端到端通路**
  - CLI 能接收 tar 路径；
  - provider 能读取 tar 并暴露基本文件访问；
  - analyzer 仅识别 OS 信息；
  - report 只输出 OS 信息（JSON）。

- **M1：完整 apk 包清单**
  - extract 能构建基本 FS 视图；
  - analyzer 能解析 apk 包数据库；
  - inventory 与 JSON 输出打通；
  - CLI 支持 `-o json` 输出完整包清单。

- **M2：体验与健壮性**
  - 支持 `-o table`；
  - 完善错误信息与 `loupe packages -h` 帮助文案；
  - 增加常见异常测试与友好提示。

---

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

---

## 阶段 3

### 目标

在阶段 0/1 能力基础上，完成针对单个 Alpine 镜像的漏洞扫描闭环：

- 输入：本地 Alpine OCI tar 镜像；
- 处理：利用阶段 0 产出的 inventory 和阶段 1 的 vulndb 匹配受影响包；
- 输出：以 JSON/表格打印漏洞列表，支持按严重等级、包名等查看和筛选，形成可用于审计与整改的报告。

### 范围

**范围内：**
- Alpine OS + apk 包的漏洞匹配；
- 实现 `matcher` 层，将包与 vulndb 匹配为漏洞列表；
- 在 CLI 中提供扫描入口（独立 `scan` 命令或 `loupe package --with-vuln`）；
- 定义统一漏洞报告模型，支持 JSON/表格输出；
- 支持基础过滤/排序（严重等级、包名、有无修复版本等）。

**不在范围内：**
- 不支持非 Alpine OS 或其他包管理器（deb/rpm/pip/npm 等）；
- 不实现策略引擎与风险评分；
- 不提供 TUI/Web UI，仅 CLI 报告；
- 不支持批量镜像扫描；
- 不做复杂性能调优与分布式执行。

### 验收标准

- CLI 支持对单个 Alpine 镜像执行扫描，例如：
  - `loupe scan -i testdata/alpine.tar -d vuln.db -o json`；
- 对包含已知漏洞包的 Alpine 镜像：
  - 正确识别所有已安装包；
  - 查询 vulndb 返回匹配漏洞记录；
  - 每条结果至少包含：
    - 包名、包版本、OS family、OS version；
    - 漏洞 ID、来源、概要、严重等级；
    - 版本约束、是否命中受影响区间、修复版本（如有）。
  - JSON 输出字段稳定，便于机器消费；
  - 表格输出可读，支持按严重等级分组或排序。
- 异常行为：
  - 无漏洞时输出“0 条漏洞”；
  - DB 路径不存在或 schema 不兼容时报错并退出；
  - 镜像 OS 非 Alpine 时提示“暂不支持的 OS 家族”。

### 技术路径

- [`internal/matcher/`](internal/matcher/.gitkeep)
  - 实现 Alpine/apk 匹配引擎：
    - 输入：`inventory.Inventory` 的 OS 与 Packages；
    - 依赖：`vulndb.FindVulnsForPackage`；
    - 输出：`MatchedVuln` 列表及按包/按漏洞聚合视图。
- [`internal/vulndb/`](internal/vulndb/types.go:107)
  - 复用 `PackageKey`、`MatchedVuln`；
  - 如有需要，补充按严重度排序、批量查询等辅助函数。
- [`internal/report/`](internal/report/report.go:1)
  - 在 `Renderer` 基础上扩展漏洞报告渲染：
    - JSON 渲染：输出 inventory + 漏洞列表统一结构；
    - 表格渲染：以“每行一个漏洞命中”为粒度。
- [`internal/app/`](internal/app/package.go:1, internal/app/vulndb.go:1)
  - 新增或扩展 `ScanService`：
    - 串联 provider → extract → analyzer → inventory → matcher → report；
    - 管理 vulndb 连接与 matcher 依赖注入。
- [`cmd/`](cmd/command.go:1, cmd/package.go:1)
  - 设计 CLI 扫描入口与参数；
  - 解析 DB 路径、输出格式、过滤选项等，并传递给 app 层。

### 详细子任务

#### 1. CLI 与用户体验

- 入口方案：
  - 方案 A：新增 `loupe scan`：
    - `-i, --input`：OCI tar；
    - `-d, --database`：SQLite 路径；
    - `-o, --output`：`json`/`table`，默认 `table`；
    - `--severity`：严重等级过滤（如 `>=HIGH`）；
    - `--package`：按包名过滤；
    - `--with-fixed`：仅展示存在修复版本的漏洞；
    - `--os-only`：仅输出 OS 信息与整体诊断。
  - 方案 B：在 `loupe package` 中增加：
    - `--with-vuln`：启用漏洞扫描；
    - `-d, --database`：DB 路径；
    - 保证未加 `--with-vuln` 时行为等价阶段 0。
- 推荐路径：先在 `loupe package` 中实现 `--with-vuln`（复用现有流程），后续视需要再暴露 `scan`。
- 在 [`cmd/package.go`](cmd/package.go:1) 中：
  - 新增 `--with-vuln`、`-d/--database` 参数；
  - 当启用 `--with-vuln` 时校验必须提供 `--database`；
  - 将参数封装为内部 `ScanOptions`（WithVuln/DatabasePath/SeverityFilter/PackageFilter/WithFixedOnly）。

#### 2. matcher：漏洞匹配引擎

- 在 `internal/matcher` 新增实现文件（如 `matcher.go`、`alpine.go`）：
  - 定义接口：
    - `type Service interface { MatchInventory(ctx context.Context, inv *inventory.Inventory) ([]vulndb.MatchedVuln, error) }`；
    - `type Store interface { FindVulnsForPackage(ctx context.Context, key vulndb.PackageKey) ([]vulndb.MatchedVuln, error) }`。
  - 基本算法：
    - 遍历 `Inventory.Packages`；
    - 将包映射为 `PackageKey`：
      - `PackageName` ← `Package.Name`；
      - `PackageVersion` ← `Package.Version`；
      - `OSFamily` ← `OS.Family`（仅支持 `alpine`）；
      - `OSVersion` ← `OS.Version`；
    - 调用 `Store.FindVulnsForPackage` 获取 `MatchedVuln`；
    - 聚合所有结果并去重同一漏洞 ID+包。
  - Alpine 特化：
    - 若 `OS.Family != alpine`，直接返回“不支持的 OS”错误；
    - apk 版本比较逻辑复用 `vulndb`，在失败时记录日志，并可标记为“unknown”匹配。

#### 3. app：扫描编排

- 在 [`internal/app`](internal/app/package.go:1) 中新增 `scan.go`：
  - 定义：
    - `ScanRequest`：InputPath、OutputFormat、WithVuln、DatabasePath、SeverityFilter、PackageFilter、WithFixedOnly；
    - `ScanResult`：`Inventory` + `[]MatchedVuln`（内部使用）。
  - 实现 `ScanService`：
    - 复用现有构建 Inventory 的流程（可抽 `buildInventory(ctx, inputPath)` 辅助函数）；
    - 当 `WithVuln` 为 true：
      - 打开/初始化 vulndb；
      - 调用 matcher 获取漏洞列表；
    - 根据 `-o` 参数选择 report 渲染：仅 inventory 或 inventory+vulns。

#### 4. report：漏洞报告输出

- 在 `internal/report` 下新增 `VulnReport` 视图：
  - `VulnReport`：包含 OS 与若干 `PackageWithVulns`；
  - `PackageWithVulns`：`Package` + `[]VulnEntry`；
  - `VulnEntry`：ID、Source、Summary、Severity、PackageVersion、VersionRange、FixedVersion。
- 在 [`internal/report/json.go`](internal/report/json.go:1) 中：
  - 新增 `RenderVulnJSON(report VulnReport, w io.Writer)`。
- 在 [`internal/report/table.go`](internal/report/table.go:1) 中：
  - 新增 `RenderVulnTable(report VulnReport, w io.Writer)`：
    - 每行：`SEVERITY | PACKAGE | INSTALLED | FIXED | VULN_ID | SOURCE | SUMMARY`；
    - 按严重等级排序：CRITICAL > HIGH > MEDIUM > LOW > UNKNOWN。
- 在 [`internal/report/report.go`](internal/report/report.go:1) 中：
  - 增加构造函数 `NewVulnRenderer(format string, report VulnReport) (Renderer, error)`。

#### 5. 端到端流程与 Mermaid

- 数据流串联：
  - `OCI tar` → `provider` → `extract` → `analyzer` → `inventory` → `matcher` → `vulndb` → `report`。

```mermaid
flowchart LR
    A[输入 OCI tar 文件] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 解析 OS 和 apk 包]
    D --> E[inventory 构建统一清单]
    E --> F[matcher 针对每个包构造查询键]
    F --> G[vulndb 按包名和版本查询受影响记录]
    G --> H[matcher 聚合生成漏洞命中列表]
    E --> I[report 组合 inventory 和漏洞命中]
    H --> I
    I --> J[JSON 或表格形式输出扫描报告]
```

#### 6. 测试与示例

- 准备：
  - 含已知漏洞包的 Alpine 镜像 tar；
  - 对应 `vuln-test.db`，包含这些包的受影响记录与修复版本。
- 单测：
  - matcher：构造虚拟 `Inventory` 与内存 `Store`，验证匹配结果、非 Alpine OS 错误、重复去重；
  - report：针对小型 `VulnReport` 验证 JSON/表格输出结构；
  - ScanService：使用 stub provider/extract/inventory/matcher/vulndb 验证编排与错误路径。
- 端到端：
  - `loupe package -i testdata/alpine.tar --with-vuln -d testdata/vuln-test.db -o json`：校验漏洞条目数量与关键字段；
  - `loupe package -i testdata/alpine.tar --with-vuln -d testdata/vuln-test.db -o table`：校验表格输出包含预期漏洞 ID 与包名。

### 阶段内里程碑

- **M0：最小扫描闭环（JSON 输出，无过滤）**
  - matcher 能对 `Inventory` 中每个包调用 `FindVulnsForPackage` 并返回 `MatchedVuln`；
  - CLI 支持 `--with-vuln` 与 `-d` 参数；
  - JSON 输出包含 OS、包列表及其漏洞条目；
  - 无漏洞场景 `vulns` 为空列表，退出码为 0。

- **M1：输出与过滤增强**
  - 实现 `RenderVulnTable`；
  - 支持 `--severity`、`--package`、`--with-fixed` 等过滤；
  - 按严重等级排序输出；
  - 更新帮助文档与示例用法。

- **M2：健壮性与边界处理**
  - 针对 DB 不存在/schema 不兼容、非 Alpine 镜像、部分包无任何记录等情况补充测试与错误信息；
  - 对 matcher 做基础性能与日志优化：
    - 支持简单缓存或批量查询，减少 DB 往返；
    - 在日志中输出“扫描包数量”和“命中漏洞数量”等统计。
