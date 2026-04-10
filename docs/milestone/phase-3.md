## 阶段 3

### 目标

在阶段 0/1/2 能力基础上，补齐对 Debian 系统的基础支持，实现 Debian 镜像的软件清单构建与漏洞扫描打通（以当前实现能力为准）：

- 输入：包含 Debian rootfs 的本地 OCI tar 镜像；
- 处理：识别 Debian OS 信息，解析 dpkg 包数据库，利用 Debian security-tracker + 现有 vulndb/matcher 完成漏洞匹配；
- 输出：以 JSON/表格形式统一展示 Alpine + Debian 的漏洞扫描结果，CLI 与报告格式与现有设计保持一致。

> 说明：本阶段文档已对齐当前代码实现现状，暂不覆盖更高级的策略引擎、多发行版混合等“理想目标”，后续可在阶段 4 继续演进。

### 范围

**范围内：**

- Debian OS 与 dpkg 包的识别与清单构建；
- 在 analyzer/inventory 层复用通用模型，支持 Debian OS ID 与 deb 包类型；
- 在 vulndb 中接入 Debian security-tracker 漏洞源，并通过统一模型与 matcher 打通；
- 在 matcher 中基于 Debian 包与版本约束完成漏洞匹配（实现了完整的 dpkg 版本比较语义）；
- 在 CLI 层复用 `loupe package` 与 `loupe scan` 能力，实现对 Debian 镜像的扫描；
- 报告输出（JSON/表格）对 Debian 与 Alpine 统一建模、统一字段。

**不在范围内：**

- 不支持 rpm、apk 之外的其他包管理器（如 pacman、emerge 等）；
- 不支持容器运行时内在线上环境扫描，仅针对离线 OCI tar 镜像；
- 不做复杂的多发行版同镜像混合场景处理（假设一个镜像只包含一个主 OS）；
- 不实现高级策略引擎（如策略基线、合规检查等）；
- 暂未对 Debian 不同发行版仓库（如 main、security、backports）做细粒度策略控制，仅在解析层保留 Source/Repository 信息。

### 验收标准

- 对典型 Debian 镜像（如基于 debian:stable 的 rootfs OCI tar）：
  - `loupe package -i debian.tar -o json` 能输出包含 OS 与 dpkg 包的软件清单；
  - `loupe scan -i debian.tar -d vuln.db -o table` 能输出表格形式的漏洞报告；
  - `loupe scan -i debian.tar -d vuln.db -o json` 能输出 JSON 形式的漏洞报告。
- OS 识别正确：
  - 能通过 `/etc/os-release` 或 `/etc/debian_version` 识别 ID 为 `debian`，并解析版本号；
- 包清单完整性：
  - 能从 `/var/lib/dpkg/status` 文件中解析出已安装包，包含名称、版本、arch、source（如可获取）；
- 漏洞匹配：
  - 通过 Debian security-tracker 数据源，将 deb 包与漏洞记录正确关联；
  - 在测试镜像中包含已知有漏洞的 deb 包时，能在报告中看到对应漏洞记录；
- 多发行版兼容：
  - 对 Alpine 镜像保持原有行为不变；
  - 对非 Alpine/非 Debian 镜像，给出“暂不支持的 OS 家族”类的错误信息或提示（依赖 `common.OSAlpine`/`common.OSDebian` 分支逻辑）。

### 技术路径

#### 1. analyzer 层扩展：Debian OS 与 dpkg 包

- OS 检测与抽象：[`internal/analyzer/types.go`](internal/analyzer/types.go:1)
  - 使用 `OSResult` 表达通用的 OS 信息：`Name`、`ID`、`VersionID`、`Pretty`；
  - 要求 Debian OS 检测实现返回 `ID == debian`，以便后续 inventory 层识别；
- Debian OS 检测：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
  - 在 `DetectOS` 中通过 `/etc/os-release`、`/etc/debian_version` 检测 Debian；
  - 为 Debian 构造 `OSResult`，其中：
    - `ID` 为 `debian`；
    - `VersionID` 为解析出的主版本号，例如 `12` 或 `12.5`；
- Debian dpkg 包解析：[`internal/analyzer/debian.go`](internal/analyzer/debian.go:1)
  - `DebianAnalyzer.Analyze()` 负责解析 `/var/lib/dpkg/status`；
  - 使用 `bufio.Scanner` 按段（空行分隔）解析包条目：
    - 支持 `Package` / `Name`、`Version`、`Architecture`、`Source` 等字段；
    - 忽略多行字段内容，仅关注包名、版本、架构、来源等核心信息；
    - 若缺少包名或版本则跳过该条目；
  - `Analyze` 返回 `PackageResult{Packages: []PackageInfo}` 供 inventory 使用；
- analyzer 工厂：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
  - `NewAnalyzerFactory(osResult, fs)` 根据 OSResult.ID 选择具体包解析器：
    - `alpine` 使用 APK analyzer；
    - `debian` 使用 `DebianAnalyzer`；

#### 2. inventory 层扩展：支持多 OS family

- 统一清单模型：[`internal/inventory/types.go`](internal/inventory/types.go:1)
  - `OS` 结构：
    - `Name`：如 `Debian GNU/Linux`；
    - `Version`：对应 analyzer 返回的 `VersionID`；
    - `ID`：OS 标识，如 `alpine`、`debian`；
    - `IDLike`、`Pretty` 为可选展示字段；
  - `Package` 结构：
    - `Type` 为包管理类型字符串，目前支持 `apk`、`deb`；
    - `Source` 存储仓库/来源信息；
- inventory 构建：[`internal/inventory/builder.go`](internal/inventory/builder.go:1)
  - `Builder.Build()`：
    - 调用 `analyzer.DetectOS` 获取 `OSResult`；
    - 调用 `analyzer.NewAnalyzerFactory` 获取针对 Alpine 或 Debian 的包解析器；
    - 将 `PackageResult.Packages` 映射为统一的 `inventory.Package` 列表；
  - 包类型检测：
    - `DetectPkgType(osId string) PackageType`：
      - `common.OSAlpine` → `PkgTypeAPK`；
      - `common.OSDebian` → `PkgTypeDeb`；
      - 其他 OS 返回空字符串，表示暂不支持；

#### 3. vulndb 扩展：Debian 漏洞源与模型对齐

- 漏洞源选择与工厂：[`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)
  - `NewFetcher` 支持 `common.VulnSourceDebian`，返回 `NewDebianFetcher`；
- Debian 数据拉取：[`internal/fetcher/debian.go`](internal/fetcher/debian.go:1)
  - `DebianFetcher` 从 Debian security-tracker 统一 JSON 地址拉取数据：
    - 默认 URL：`https://security-tracker.debian.org/tracker/data/json`；
    - 默认本地落盘路径：`./data/debian/debian-security-tracker.json`；
    - 支持带重试的下载逻辑与简单的指数退避；
  - 在 `MetaStore` 中记录 `SourceMetaVersion`：
    - `Source = common.VulnSourceDebian`；
    - `FeedName = debian-security-tracker.json`；
- RawAdvisory 封装：[`internal/fetcher/debian.go`](internal/fetcher/debian.go:185)
  - `Fetch` 返回的 `RawAdvisory`：
    - `Source = common.VulnSourceDebian`；
    - 通过 `Metadata["file_path"]` 将本地 JSON 文件路径传给解析层；
- 统一模型映射：[`internal/vulndb/types.go`](internal/vulndb/types.go:1)
  - 使用统一的 `Vulnerability`、`AffectedPackage`、`PackageKey`、`MatchedVuln` 模型表达 Debian 记录：
    - `AffectedPackage.Ecosystem` 可使用如 `deb` 或 `debian` 的约定值；
    - `OSFamily`、`OSVersion` 与 inventory 中的 `OS.ID`、`OS.Version` 对齐；

> 说明：Debian security-tracker 的 JSON → 内部模型解析逻辑在 [`internal/fetcher/parser/debian.go`](internal/fetcher/parser/debian.go:1) 中实现，此处不再展开字段级细节。

#### 4. matcher 扩展：Debian 版本与匹配逻辑

- 统一入口：[`internal/matcher/matcher.go`](internal/matcher/matcher.go:1)
  - 根据 `Inventory.OS.ID` 将匹配请求分发到 Alpine 或 Debian 匹配实现；
  - 对于不支持的 OS family，返回统一错误，便于上层报告“暂不支持的 OS 家族”；
- Debian 匹配实现：[`internal/matcher/debian.go`](internal/matcher/debian.go:1)
  - `DebianMatcher.MatchInventory`：
    - 遍历 `inventory.Inventory.Packages`，构造 `vulndb.PackageKey`：
      - `PackageName`/`PackageVersion` 来自清单；
      - `OSFamily`、`OSVersion` 来自 `Inventory.OS`；
    - 通过 `db.FindAffectedPackage` 查询受影响的包记录；
    - 对每条记录调用 `matchVersion` 判断当前版本是否落在漏洞影响范围内；
  - Debian 版本比较：
    - `compareDebVersion` 实现完整的 Debian/dpkg 版本比较语义：
      - 支持 `epoch:upstream-revision` 结构；
      - 按 Debian 规则处理 `~`，在排序中始终小于其他字符；
      - 区分 upstream 与 debian revision；
    - `matchVersion` 通过组合 `compareDebVersion` 支持 `<=`、`<`、`>=`、`>`、`=` 前缀的版本约束；

#### 5. report 与 CLI：统一多发行版输出

- 报告结构：[`internal/report/types.go`](internal/report/types.go:1)
  - `VulnReport.OS` 使用 `OSView`：
    - `Family`：OS family 标识（与 `inventory.OS.ID`、`vulndb.AffectedPackage.OSFamily` 对齐）；
    - `Name`、`Version`：展示友好的 OS 名称与版本；
    - `PackageSize`、`VulnSize`：包数量与漏洞数量统计；
  - `PackageVulns` 表达包级漏洞详情：
    - `Type` 字段与 `inventory.Package.Type` 对齐，Debian 场景为 `deb`；
- JSON 与表格输出：
  - [`internal/report/json.go`](internal/report/json.go:1)：
    - 将 matcher 返回的 `MatchedVuln` 与 inventory 映射为统一的 `VulnReport` 结构；
    - 输出中包含 OS family 与 version 字段，区分 Alpine 与 Debian；
  - [`internal/report/table.go`](internal/report/table.go:1)：
    - 基于 `VulnReport` 输出表格形式的扫描报告；
    - 表格中包含包名、版本、漏洞 ID、严重性等字段；
- CLI 集成：
  - 包清单命令：[`cmd/package.go`](cmd/package.go:1)
    - `loupe package -i <image>.tar -o json|table`：
      - 调用 `app.NewPackagesService().Run`，内部通过 inventory 构建统一清单；
      - 对 Debian 镜像无需额外参数：OS 检测 → Debian analyzer → deb 包清单；
  - 扫描命令：[`cmd/scan.go`](cmd/scan.go:1)
    - `loupe scan -i <image>.tar -d vuln.db -o json|table`：
      - 调用 `app.NewScanService().Scan`，内部完成 inventory + matcher + report 全链路；
      - 对 Debian 镜像同样无需 OS 特定参数；
  - 漏洞数据库命令：[`cmd/vulndb.go`](cmd/vulndb.go:1)
    - 通过 `loupe vulndb fetch --source debian` 使用 `NewDebianFetcher` 拉取 Debian security-tracker 数据，生成/更新 `vuln.db`；

#### 6. 端到端流程与 Mermaid

- 多发行版支持的数据流：

```mermaid
flowchart LR
    A[输入 OCI tar 文件] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 检测 OS ID]
    D --> D1[analyzer alpine 分支处理 apk 包]
    D --> D2[analyzer debian 分支处理 dpkg 包]
    D1 --> E[inventory 构建统一清单]
    D2 --> E
    E --> F[matcher 按包构造查询键并选择对应 family 匹配逻辑]
    F --> G[vulndb 查询受影响记录 支持 alpine 与 debian]
    G --> H[matcher 聚合生成漏洞命中列表]
    E --> I[report 组合 inventory 和漏洞命中]
    H --> I
    I --> J[JSON 或表格输出统一扫描报告]
```

#### 7. 测试与示例

- 准备测试数据：
  - 在 `testdata/debian/` 下放置：
    - `debian-sample.tar`：包含少量已知包的 Debian rootfs；
    - 通过 `loupe vulndb fetch --source debian` 拉取的 `debian-security-tracker.json`，用于构建 `vuln-test-debian.db`（或复用默认 `vuln.db`）；
- 单元测试与集成测试建议：
  - analyzer：
    - 针对虚构 `os-release` 与 `debian_version` 内容，验证 Debian OS 识别与字段映射（[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)）；
    - 针对简化的 `/var/lib/dpkg/status` 样本，验证包解析逻辑（[`internal/analyzer/debian.go`](internal/analyzer/debian.go:1)）；
  - vulndb：
    - 针对 Debian security-tracker 样本 JSON，验证解析与入库（[`internal/fetcher/parser/debian.go`](internal/fetcher/parser/debian.go:1)）；
    - 验证按照 `PackageKey` 查询时能返回预期 Debian 漏洞（[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1)）；
  - matcher：
    - 构造 Debian `Inventory` 与对应的 `MatchedVuln` 样本，验证匹配与版本过滤逻辑（[`internal/matcher/debian.go`](internal/matcher/debian.go:1)）；
  - report：
    - 验证在 Debian 场景下 JSON 与表格输出结构与字段完整性（[`internal/report/json.go`](internal/report/json.go:1)，[`internal/report/table.go`](internal/report/table.go:1)）。
- 端到端测试示例：
  - 构建或拉取 Debian 镜像 tar：
    - 例如 `debian-sample.tar` 或官方 `debian:stable` 导出的 rootfs；
  - 初始化与更新 Debian 漏洞数据库：
    - `loupe vulndb init -d vuln.db`；
    - `loupe vulndb fetch --source debian -d vuln.db`：拉取 Debian security-tracker 数据；
  - 软件清单：
    - `loupe package -i testdata/debian/debian-sample.tar -o json`：
      - 校验 OS ID 为 `debian`，包列表包含预期 dpkg 包；
  - 漏洞扫描：
    - `loupe scan -i testdata/debian/debian-sample.tar -d vuln.db -o json`：
      - 校验漏洞条目数量与关键字段（ID、severity、package/version 等）；
    - `loupe scan -i testdata/debian/debian-sample.tar -d vuln.db -o table`：
      - 校验表格输出包含预期漏洞 ID、包名与严重等级。

### 阶段内里程碑

- **M0：Debian 软件清单支持**
  - analyzer 能识别 Debian OS ID 与 version；
  - 能解析 `/var/lib/dpkg/status` 并构建 Debian 包清单；
  - `loupe package -i debian.tar -o json` 输出 Debian OS + 包列表。

- **M1：Debian 漏洞数据库与匹配打通**
  - vulndb 接入 Debian security-tracker 漏洞源，并完成解析与入库；
  - matcher 能对 Debian `Inventory` 中的包调用 `FindAffectedPackage` 并返回 `MatchedVuln`；
  - 通过针对样本镜像与样本 DB 的测试，验证基本漏洞匹配能力。

- **M2：多发行版统一扫描体验**
  - CLI 与报告层在用户视角下对 Alpine 与 Debian 行为一致，仅 OS family 不同；
  - 支持在同一 CLI 与报告格式下查看 Alpine 与 Debian 的漏洞结果；
  - 对 Debian 场景下的错误与边界情况（如缺失 dpkg 状态文件、无漏洞命中等）提供清晰提示。