## 阶段 2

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