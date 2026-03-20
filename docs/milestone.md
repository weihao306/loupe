# 开发计划

## 阶段 0

### 目标

实现基于 OCI 镜像 tar 文件的软件包信息格式化输出，镜像基于 alpine。阶段 0 仅关注：从本地单个 OCI tar（alpine rootfs）中解析出 OS 与已安装软件包信息，并以统一结构输出，供后续漏洞扫描阶段复用。

### 范围与不做的事情

**范围内：**
- 输入：本地文件系统中的单个 OCI 镜像 tar 文件（内容为 alpine rootfs）。
- 输出：结构化的软件包清单（包含 OS 信息与已安装包信息），支持表格和 JSON 至少一种输出形式。

**不在阶段 0 范围内：**
- 不从远程 registry 拉取镜像，仅处理已存在的 tar 文件。
- 不集成漏洞数据库与漏洞匹配逻辑。
- 不做性能优化和缓存等高级特性。

### 验收标准

- 命令行可执行：`loupe package -i /path/to/alpine.tar -o json` 能正确运行，无 panic 或明显错误日志。
- 至少支持 `-o table` 和 `-o json` 两种输出格式，输出结构与字段定义稳定，可供后续阶段直接复用。
- 对一个典型的 alpine 镜像 tar 能识别出：
  - OS 名称、版本等基本信息；
  - 若干已安装包（包含名称、版本、arch、来源仓库等基础字段）。
- 对非预期输入（文件不存在、非 tar、tar 中无符合预期的 layer 结构）能给出清晰错误信息。

### 技术路径

结合项目结构（见 README）：

- [`cmd/`](cmd/main.go)
  - 增加 CLI 子命令（例如 `package`），负责参数解析与调用内部 app。
- [`internal/provider/`](internal/provider/.gitkeep)
  - 基于 OCI 镜像 tar 的 provider：打开并遍历 tar，识别 manifest/config/layers，暴露统一的 layer 读取接口。
- [`internal/extract/`](internal/extract/.gitkeep)
  - 基于 provider 的 layer 内容实现文件系统视图重建（至少能读取 `etc/os-release`、`lib/apk/db/installed` 等关键文件）。
- [`internal/analyzer/`](internal/analyzer/.gitkeep)
  - OS analyzer：识别 alpine 及其版本。
  - Package analyzer（apk）：解析 `lib/apk/db/installed`，得到包清单。
- [`internal/inventory/`](internal/inventory/.gitkeep)
  - 定义 OS、Package 的统一模型，并提供从 analyzer 结果到统一模型的转换逻辑。
- [`internal/report/`](internal/report/.gitkeep)
  - 针对 inventory 的 OS 与包清单实现 table / JSON 输出。
- [`internal/app/`](internal/app/.gitkeep)
  - 负责整体编排：从 tar 文件到 inventory，再到 report 输出。

### 详细子任务

#### 1. CLI 接口设计与实现

1.1 子命令与参数

- 新增命令：
  - `loupe package`：针对镜像构建软件包清单。
- 核心参数：
  - `-i, --input`：必选，OCI tar 文件路径。
  - `-o, --output`：可选，输出格式，枚举值 `table`、`json`，默认 `table`。
  - `--os-only`：可选，仅输出 OS 信息（便于调试）。

1.2 在 [`cmd/main.go`](cmd/main.go) 中集成

- 选择 flag 或 cobra 等方式实现参数解析（后续若需要更多子命令，可在此阶段完成基础 CLI 框架搭建）。
- 将解析后的参数构造成内部 app 层的请求结构，例如 `app.PackagesRequest`。

#### 2. provider 层：OCI tar 读取

2.1 接口设计

- 在 [`internal/provider/`](internal/provider/.gitkeep) 中定义抽象接口，例如：
  - `ImageProvider`：`ListLayers`、`OpenLayer` 等；
  - `LayerReader`：封装对单个 layer tar 的遍历（读取文件内容、遍历路径）。

2.2 tar provider 实现

- 支持：
  - 从本地路径打开 tar 文件；
  - 解析标准 OCI layout（manifest.json 或 oci-layout + index.json）；
  - 基于 manifest 获取所有 layer，并能按顺序访问。

2.3 阶段 0 的最小实现

- 仅支持：
  - 单架构、单 manifest 的常见场景；
  - 能读取 rootfs 层中的关键元信息文件即可。

#### 3. extract 层：文件系统视图与关键文件访问

3.1 文件访问接口

- 在 [`internal/extract/`](internal/extract/.gitkeep) 中定义：
  - `FSView` 或类似接口，用于按路径读取最终“合成后”的文件内容。

3.2 基础合成逻辑

- 按 layer 顺序应用：
  - 普通文件/目录覆盖；
  - 阶段 0 可先忽略复杂 whiteout，只实现最基础的删除/覆盖逻辑或留 TODO。

3.3 高层 API

- 封装常用路径读取方法：
  - 读取 OS 识别所需文件（例如 `/etc/os-release`、`/etc/alpine-release`）；
  - 读取 apk 软件包数据库（例如 `/lib/apk/db/installed`）。

#### 4. analyzer 层：识别 OS 与软件包

4.1 OS analyzer

- 在 [`internal/analyzer/`](internal/analyzer/.gitkeep) 中：
  - 定义 `OSInfo` 结构（名称、版本、ID、ID_LIKE 等）；
  - 实现 alpine 识别逻辑：
    - 解析 `/etc/os-release`、`/etc/alpine-release`，提取 `ID`、`VERSION_ID` 等。

4.2 apk package analyzer

- 解析 `/lib/apk/db/installed`：
  - 提取：包名、版本、arch、安装时间（如有）、来源仓库（如有）；
  - 实现解析器，将文件内容转换为包结构列表。

4.3 与 inventory 对接

- 将 analyzer 输出转换为统一的 `inventory.OS`、`inventory.Package` 模型（见下一节）。

#### 5. inventory 层：统一模型与聚合

5.1 统一模型

- 在 [`internal/inventory/`](internal/inventory/.gitkeep) 中定义：
  - `OS`：name、version、family、id_like 等；
  - `Package`：name、version、arch、type（apk）、source、layerID（可选）等；
  - `Inventory`：包含一个 OS 与多个 Package 列表。

5.2 构建接口

- 提供从 analyzer 输出到 `Inventory` 的构建函数：
  - `BuildInventory(fsView)`：内部依赖 OS analyzer 和 apk analyzer。

#### 6. report 层：输出格式化

6.1 JSON 输出

- 在 [`internal/report/`](internal/report/.gitkeep) 中提供：
  - `RenderJSON(inventory.Inventory, io.Writer)`：稳定字段命名，作为后续阶段的对外契约之一。

6.2 表格输出

- 提供 `RenderTable(inventory.Inventory, io.Writer)`：
  - 使用标准库实现简易表格输出；
  - 列示例：name、version、arch、type、source。

6.3 CLI 集成

- 在 app 层根据用户指定的输出格式调用不同的 renderer。

#### 7. app 层编排

7.1 应用服务

- 在 [`internal/app/`](internal/app/.gitkeep) 中新增：
  - `PackagesService`（或类似结构），负责：
    - 创建 tar provider；
    - 构建 FS 视图；
    - 调用 analyzer 构建 inventory；
    - 调用 report 输出。

7.2 错误处理与日志

- 统一错误信息：
  - 输入文件不存在或不可读；
  - tar 格式不符合预期；
  - 未识别到支持的 OS；
  - 未解析到任何包（可视为 warning 而非 hard error）。

7.3 与 cmd 的边界

- cmd 层只做参数解析和调用 app；
- 业务与技术细节封装在 app/internal，便于后续扩展漏洞扫描、更多 provider 等功能。

#### 8. 测试与示例数据

8.1 测试镜像准备

- 准备一个或多个简单的 alpine 镜像，并导出 tar 作为测试数据（可放在 `testdata/` 目录）。

8.2 单元测试

- provider：给定小型 tar，验证能正确列出 layer 与关键文件；
- analyzer：给定虚构的 `os-release`、`installed` 文件内容，验证解析逻辑；
- inventory：验证聚合结果结构正确。

8.3 端到端测试

- 针对 `loupe packages -i testdata/alpine.tar -o json` 编写集成测试，校验输出结构和部分字段内容。

### 阶段内里程碑

为控制复杂度，将阶段 0 拆分为多个小里程碑：

- **M0: 最小端到端通路打通**
  - CLI 能接收 tar 路径；
  - provider 能读取 tar 并暴露简单文件访问接口（不考虑完整合成）；
  - analyzer 仅识别 OS 信息；
  - report 只输出 OS 信息（JSON）。

- **M1: 完整包清单输出（apk）**
  - extract 能构建基本 FS 视图；
  - analyzer 能解析 apk 包数据库，得到包列表；
  - inventory 模型与 JSON 输出打通；
  - CLI 支持 `-o json` 输出完整包清单。

- **M2: 体验优化与健壮性**
  - 输出表格格式 `-o table`；
  - 错误信息与帮助文案整理（例如 `loupe packages -h`）；
  - 对常见异常情况增加测试用例与友好提示。
  

---

## 阶段 1

### 目标

从网络获取公开漏洞数据，整理并落地到本地 SQLite 数据库，建立与 `inventory` 中 OS / Package 模型兼容的漏洞数据模型，为后续漏洞匹配与筛查阶段提供基础数据源。

本阶段只聚焦于：

- 从若干漏洞数据源 NVD/OVS/Alpine安全公告 等拉取或同步数据；
- 进行必要的清洗、归一化与结构化；
- 存储到本地 SQLite，并提供基础查询接口（按包名、版本、生态、OS 等）。

不负责完成完整的“镜像 → 漏洞列表”的扫描闭环，只搭好“漏洞数据侧”的基础设施。

### 范围与不做的事情

**范围内：**

- 选择 1–2 个主数据源（NVD/OVS）；
- 实现 HTTP 拉取与本地缓存机制（etag / last-modified 或时间戳）；
- 设计漏洞数据库 schema（SQLite），包含：
  - 漏洞基本信息（ID、描述、严重等级、CWE 等）；
  - 受影响包维度（包名、版本约束、生态类型，如 apk）；
  - 受影响 OS / 发行版范围；
- 提供基础的读写接口：
  - 初始化 / 迁移（schema 创建）；
  - 数据导入 / 更新；
  - 基于包名 + 版本的漏洞查询接口（后续 matcher 可直接调用）。

**不在阶段 1 范围内：**

- 不做复杂的版本约束解析与比较（如 semver 的所有边界情况），只支持满足 Alpine / apk 需求的最小集合；
- 不做镜像扫描入口整合，`loupe packages` 仍只输出包清单，不输出漏洞结果；
- 不做 UI 或报告层面的漏洞展示，仅提供数据与查询接口；
- 不设计多种数据库后端，本阶段仅支持单文件 SQLite。

### 验收标准

- 在本仓库根目录提供 CLI 子命令，例如：
  - `loupe vulndb init -d /path/to/vuln.db`：初始化 SQLite schema；
  - `loupe vulndb fetch --source alpine -d /path/to/vuln.db`：从数据源拉取并导入漏洞数据；
  - `loupe vulndb stats -d /path/to/vuln.db`：输出当前数据库中的漏洞条目数、受影响包条目数等统计信息。

- 能从至少一个 Alpine 相关漏洞源成功拉取数据，导入后：

  - 数据库中存在若干漏洞记录（例如 CVE 级别的若干条目）；
  - 每条漏洞记录至少包含：漏洞 ID、来源（alpine / nvd 等）、概要描述、严重程度（如 critical/high/medium/low/unknown）、发布时间或引用时间；
  - 对于 Alpine 包，能记录：包名、版本约束（如 `<= 2.12.3-r0`）、修复版本（如有）、所属仓库或组件（如 `main`/`community`）。

- 提供基础查询 API（Go 层）：

  - 给定：包名、版本、生态（apk）、OS family（alpine）；
  - 能查询出“可能受影响”的漏洞列表（仅做粗筛，不要求本阶段就完全精准匹配）。

- 对常见错误情况提供清晰错误信息：

  - 网络错误 / 超时；
  - 数据源格式变化或解析失败；
  - SQLite 文件不可写 / schema 不兼容。

### 技术路径

结合现有项目结构，在以下目录扩展实现：

- [`internal/fetcher/`](internal/fetcher/.gitkeep)
  - 新增漏洞数据源 fetcher：负责 HTTP 拉取、增量更新控制、原始数据缓存在本地等。
- [`internal/vulndb/`](internal/vulndb/.gitkeep)
  - 新增 vulndb 子模块：负责 SQLite schema 定义、迁移、读写操作、查询接口。
- [`internal/matcher/`](internal/matcher/.gitkeep)
  - 预先定义 matcher 的接口与部分基础类型（包标识、版本约束表达），用于约束 vulndb 查询输出格式，尽管真正的“匹配”逻辑留到后续阶段。
- [`internal/app/`](internal/app/.gitkeep)
  - 新增 `VulnDBService`：编排数据源 fetcher 与 vulndb 写入。
- [`cmd/`](cmd/)
  - 新增 `vulndb` CLI 子命令入口，参数解析、调用 `VulnDBService`。

### 详细子任务

#### 1. 数据源调研与抽象接口

1.1 数据源范围

- 目标优先级：
  - 优先：NVD 或其他综合性 CVE 源（如 OSV），视格式和可用性而定。
  - 次选：Alpine 官方安全公告或可信镜像源（如 JSON/YAML 格式的漏洞数据库）

1.2 数据源抽象接口（`internal/fetcher`）

- 在 `internal/fetcher` 中定义统一接口，例如：

  - `type SourceID string`，如 `"alpine"`, `"nvd"`, `"osv"`；
  - `type Fetcher interface { Fetch(ctx context.Context, opt Options) ([]RawAdvisory, error) }`；
  - `type RawAdvisory struct { Source SourceID; Payload []byte; Metadata map[string]string }`；

- `Options` 中包含：

  - `Since` 时间（用于增量同步）；
  - `ETag`, `LastModified` 等缓存相关字段（可选，阶段 1 可以先不实现复杂缓存，只保留接口）。

1.3 Alpine 数据源 Fetcher

- 实现 `AlpineFetcher`：
  - 配置可注入基础 URL；
  - 支持拉取指定版本分支的漏洞信息（如 `v3.18` 等），阶段 1 可硬编码 1–2 个版本或统一源。

#### 2. 漏洞数据解析与归一化模型

2.1 归一化模型定义（`internal/vulndb` 或单独 `internal/vulndb/types.go`）

- 设计内部统一模型，例如：

  - `type Vulnerability struct { ID string; Source string; Summary string; Severity string; CWE []string; References []string; PublishedAt *time.Time; ModifiedAt *time.Time }`
  - `type AffectedPackage struct { VulnID string; PackageName string; Ecosystem string; VersionConstraint string; FixedVersion string; OSFamily string; OSVersion string; Repository string }`

- 其中 `Ecosystem` 对齐 `inventory.Package` 的 `type` 字段（如 `apk`），`OSFamily` 对齐 `inventory.OS.family`（如 `alpine`）。

2.2 数据源解析器

- 在 `internal/fetcher` 或 `internal/vulndb` 下为每种数据源实现解析器，例如：

  - `type AlpineParser struct {}`；
  - `func (p *AlpineParser) Parse(raw RawAdvisory) ([]Vulnerability, []AffectedPackage, error)`；

- 解析逻辑将源格式转换到统一的 `Vulnerability` + `AffectedPackage` 列表。

#### 3. SQLite schema 设计与实现（`internal/vulndb`）

3.1 Schema 设计

- 基本表：

  - `vulnerabilities`：
    - `id TEXT PRIMARY KEY`（例如 CVE-2023-XXXX 或 Alpine 自己的 ID）；
    - `source TEXT NOT NULL`；
    - `summary TEXT`；
    - `severity TEXT`；
    - `cwe TEXT`（可存 JSON 数组或逗号分隔字符串）；
    - `references TEXT`（JSON 数组或逗号分隔）；
    - `published_at DATETIME`；
    - `modified_at DATETIME`。

  - `affected_packages`：
    - `id INTEGER PRIMARY KEY AUTOINCREMENT`；
    - `vuln_id TEXT NOT NULL`（外键关联 `vulnerabilities.id`）；
    - `package_name TEXT NOT NULL`；
    - `ecosystem TEXT NOT NULL`（如 `apk`）；
    - `version_constraint TEXT`；
    - `fixed_version TEXT`；
    - `os_family TEXT`（如 `alpine`）；
    - `os_version TEXT`（如 `3.18`）；
    - `repository TEXT`；
    - `UNIQUE(vuln_id, package_name, ecosystem, os_family, os_version, repository)` 约束避免重复条目。

- 视情况添加索引：

  - `CREATE INDEX idx_affected_pkg_name ON affected_packages(package_name);`
  - `CREATE INDEX idx_affected_pkg_os ON affected_packages(os_family, os_version);`

3.2 迁移与初始化 API

- 在 `internal/vulndb` 中实现：

  - `func Open(dbPath string) (*DB, error)`：打开 SQLite；必要时创建文件；
  - `func (db *DB) Migrate(ctx context.Context) error`：执行 schema 创建 / 升级；
  - 保留版本号表（如 `schema_version`），为后续升级提供空间。

#### 4. 数据导入 / 更新逻辑

4.1 写入 API

- 在 `internal/vulndb` 中实现：

  - `func (db *DB) UpsertVulnerabilities(ctx context.Context, vulns []Vulnerability, pkgs []AffectedPackage) error`：
    - 使用事务；
    - 先 upsert `vulnerabilities`（可按 `id` + `source`）；
    - 再 upsert `affected_packages`，利用 `UNIQUE` 约束避免重复。

4.2 去重与简单冲突处理

- 若同一漏洞从不同源出现（如 NVD 与 Alpine），优先策略：

  - 阶段 1 可先简单记录多条记录（不同 `source`），在匹配阶段再合并；
  - 或采用 `source` 优先级（如 Alpine > NVD），以覆盖更新部分字段。

#### 5. 查询接口与 matcher 对接

5.1 基础查询接口（`internal/vulndb`）

- 定义查询函数，例如：

  - `func (db *DB) FindVulnsForPackage(ctx context.Context, pkg PackageKey) ([]MatchedVuln, error)`；

- `PackageKey` 对齐 `inventory` 的 OS / Package 结构，例如：

  - `type PackageKey struct { Name string; Version string; Ecosystem string; OSFamily string; OSVersion string }`；

- `MatchedVuln` 包含：

  - `Vulnerability` 基本信息；
  - `AffectedPackage` 的版本约束、修复版本等。

5.2 版本约束最小实现

- 对 Alpine / apk 的版本约束，阶段 1 可只实现：

  - 完全相等匹配：`version_constraint` 为空时认为“所有版本受影响”；
  - 简单比较：支持前缀 `<=`, `<`, `>=`, `>`, `=` 这几种，比较逻辑基于字符串拆分（版本 + `-r` 修订号）；
  - 对于无法解析的约束，保守返回“可能匹配”（留给后续阶段提升精度）。

- 在 `internal/matcher` 中预定义版本比较的接口和最小实现，使 `vulndb` 查询能调用它进行过滤。

#### 6. CLI 与 app 层编排

6.1 CLI 子命令设计（`cmd`）

- 新增子命令 `loupe vulndb`，子子命令例如：

  - `loupe vulndb init`：
    - 参数：
      - `-d, --database`：SQLite 文件路径，默认 `vuln.db`；
    - 行为：
      - 调用 `VulnDBService.Init(dbPath)`，内部执行 `Open+Migrate`。

  - `loupe vulndb fetch`：
    - 参数：
      - `--source`：`alpine` / `nvd` / 将来可扩展，默认 `alpine`；
      - `-d, --database`：数据库路径；
      - `--since`：可选，仅同步某时间之后的更新（阶段 1 可不实现，先占位）。
    - 行为：
      - `VulnDBService.FetchAndImport(source, dbPath, opt)`。

  - `loupe vulndb stats`：
    - 参数：
      - `-d, --database`：数据库路径；
    - 行为：
      - 输出 `vulnerabilities` / `affected_packages` 记录数，按 `source` 统计数目等。

6.2 app 层服务（`internal/app`）

- 新增 `type VulnDBService struct { Fetchers map[SourceID]fetcher.Fetcher; Parser Parser; VDB *vulndb.DB; Logger logger.Logger }`；

- 提供方法：

  - `func (s *VulnDBService) Init(ctx context.Context, dbPath string) error`；
  - `func (s *VulnDBService) FetchAndImport(ctx context.Context, source SourceID, dbPath string, opt Options) error`；
  - `func (s *VulnDBService) Stats(ctx context.Context, dbPath string) (Stats, error)`。

- `cmd` 层只负责参数解析与调用 `VulnDBService`。

#### 7. 错误处理与日志

7.1 错误分类

- 网络层错误：
  - DNS 失败、连接超时等；
  - 输出针对性提示，建议用户检查网络或代理配置。

- 数据源格式错误：
  - JSON/YAML 解析失败、字段缺失；
  - 在日志中输出数据源 URL 与简要错误，终端提示“数据源格式可能更新”。

- 数据库错误：
  - 文件不可写、锁冲突、schema 不兼容；
  - 统一包装为 `vulndb` 层错误，并在 CLI 中输出友好信息。

7.2 日志实践

- 使用现有 `internal/logger`：
  - fetch 过程输出进度（例如“已拉取 X 条漏洞记录”）；
  - 导入过程输出“新增 N 条、更新 M 条”。

#### 8. 测试与示例数据

8.1 示例数据准备

- 在 `testdata/vulndb/` 下放置：

  - `alpine-sample.json` 或 YAML：包含少量手工裁剪的 Alpine 漏洞数据；
  - `schema-fixture.db`（可选）：预构建的 SQLite 文件，用于只读测试。

8.2 单元测试

- fetcher：
  - 使用本地 `httptest.Server` 模拟数据源，验证 `AlpineFetcher` 的拉取逻辑。

- parser：
  - 针对示例 JSON/YAML 测试解析结果，是否能得到预期数量的 `Vulnerability` 与 `AffectedPackage`。

- vulndb：
  - 测试 `Migrate` 创建的 schema 与预期一致；
  - 测试 `UpsertVulnerabilities` 的插入、更新、去重逻辑；
  - 测试 `FindVulnsForPackage` 的基本查询与版本约束过滤。

8.3 端到端测试

- 准备一份静态 Alpine 漏洞样本源（由 `httptest.Server` 提供）：

  - `loupe vulndb init -d testdata/vuln-test.db`；
  - `loupe vulndb fetch --source alpine -d testdata/vuln-test.db`；
  - 在 Go 测试中打开 `vuln-test.db`，调用 `FindVulnsForPackage`，验证对某个已知包能查到预期漏洞条目。

### 阶段内里程碑

为控制复杂度，将阶段 1 拆分为多个小里程碑：

- **M0：最小数据链路打通**

  - 在本地使用静态示例 JSON 文件作为“数据源”；
  - 实现基础 parser，将示例文件解析为 `Vulnerability` + `AffectedPackage`；
  - 实现 SQLite schema 与 `UpsertVulnerabilities`；
  - CLI 支持 `loupe vulndb init` 与 `loupe vulndb fetch --source mock`，能将示例数据导入数据库。

- **M1：接入真实 Alpine 数据源**

  - 实现 `AlpineFetcher`，支持从真实 HTTP 源拉取数据；
  - 针对 Alpine 源实现解析器；
  - 导入真实数据到 SQLite，并验证 `stats` 输出合理条目数量；
  - 提供 `FindVulnsForPackage` 的基本实现，支持简单版本约束过滤。

- **M2：健壮性与查询扩展**

  - 增强错误处理与日志；
  - 为高频查询字段添加索引（包名、OS family, version 等）；
  - 优化版本比较逻辑，使在 Alpine 场景下有较好准确度；
  - 完成匹配接口契约（`matcher` 接口）定义，为下一阶段完整“镜像漏洞扫描”打基础。
