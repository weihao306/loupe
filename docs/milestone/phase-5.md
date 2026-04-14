## 阶段 5

### 目标

在阶段 0/1/2/3/4 能力基础上，补齐对 Red Hat 系系（RHEL、CentOS Stream、RockyLinux 等）及其他 RedHat-like 发行版的镜像扫描支持：

- 输入：包含 Red Hat 系 rootfs 的本地 OCI tar 镜像；
- 处理：识别 Red Hat 系 OS 信息，解析 rpm/dnf/yum 相关包数据库，结合 Red Hat / AlmaLinux / RockyLinux 等安全公告源及现有 NVD/OSV 等通用源进行漏洞匹配；
- 输出：以 JSON/表格形式统一展示 Alpine + Debian + Ubuntu + RedHat-like 的漏洞扫描结果，CLI 与报告格式与现有设计保持一致。

### 范围

**范围内：**

- Red Hat family 识别（如 rhel、centos、rocky、almalinux 等 ID/ID_LIKE）；
- rpm 包清单构建（基于 rpmdb / rpm -qa 格式文件，如 /var/lib/rpm/Packages 或 rpm manifest）；
- 接入至少一个 Red Hat-like 官方或社区维护的漏洞数据源（如 Red Hat OVAL、AlmaLinux OVAL、RockyLinux OVAL，或经转换后的 JSON 源），并与统一 vulndb 模型对齐；
- matcher 层增加 rpm / RedHat-like 的版本匹配与发行版过滤逻辑；
- CLI 层复用 `loupe package` 与 `loupe scan`，支持对 Red Hat-like 镜像进行扫描；
- 报告输出 JSON/表格在字段上统一表达 Alpine/Debian/Ubuntu/RedHat-like。

**不在范围内：**

- 不支持 rpm 之外的其他企业发行版包管理器（如 zypper）；
- 不支持容器运行时内在线上环境扫描，仅针对离线 OCI tar 镜像；
- 不实现复杂的订阅/授权状态检测（如 RHEL 订阅），仅基于公开漏洞数据进行评估；
- 不实现完整 OVAL 规则级合规扫描，仅支持基于包+版本的漏洞匹配；
- 不处理多发行版混合 rootfs 场景（假设一个镜像只包含一个主 OS）。

### 验收标准

- 对典型 Red Hat 系镜像（如基于 ubi8/ubi9、RockyLinux 8/9、AlmaLinux 8/9 的 rootfs OCI tar）：
  - `loupe package -i rhel.tar -o json` 能输出包含 OS 与 rpm 包的软件清单，`os.family` 为 `redhat` 或相应 family 标识；
  - `loupe scan -i rhel.tar -d vuln.db -o table` 能输出表格形式的漏洞报告；
  - `loupe scan -i rhel.tar -d vuln.db -o json` 能输出 JSON 形式的漏洞报告，字段与 Alpine/Debian/Ubuntu 模式保持一致；
- OS 识别正确：
  - 能通过 `/etc/os-release` 等文件识别 family 为 Red Hat 系（如 id_like 包含 rhel 或 centos 等），并解析主版本号与发行版名称；
- 包清单完整性：
  - 能从 rpm 数据库文件（如 `/var/lib/rpm/Packages`）或等价目录中解析出已安装包，包含名称、版本、arch、source/repository 等信息；
- 漏洞匹配：
  - 通过 Red Hat 系 OVAL/安全公告数据源，将 rpm 包与漏洞记录正确关联；
  - 在测试镜像中包含已知有漏洞的 rpm 包时，报告中能看到对应漏洞记录；
- 多发行版兼容：
  - 对 Alpine/Debian/Ubuntu 镜像保持原有行为不变；
  - 对非 Alpine/非 Debian/非 Ubuntu/非 RedHat-like 镜像，给出“暂不支持的 OS 家族”类错误信息（依赖统一 OS family 分支逻辑）。

### 技术路径

#### 1. analyzer 层扩展：Red Hat 系 OS 与 rpm 包

- OS 检测与抽象：[`internal/analyzer/types.go`](internal/analyzer/types.go:1)
  - 确认 `OSInfo` / `OSResult` 结构支持 `Family == redhat` 或等价标识，并在注释中补充；
- Red Hat OS 检测：[`internal/analyzer/redhat.go`](internal/analyzer/redhat.go:1)
  - 在 `DetectOS` 流程中增加 Red Hat 系判断逻辑：
    - 通过 `/etc/os-release` 中的 `ID`、`ID_LIKE` 字段识别 rhel、centos、rocky、almalinux 等；
    - 将 family 归一到统一值（如 `redhat`），同时保留具体 distro 名称和版本（如 `rhel-9`、`rocky-8`）；
  - 构造 `OSResult`：
    - `ID` 表示具体发行版（如 `rhel`、`rocky`）；
    - `Family` 为 `redhat`；
    - `VersionID` 表示主版本号或完整版本（如 `9.2`）；
- rpm 包解析：[`internal/analyzer/redhat.go`](internal/analyzer/redhat.go:80)
  - 分析可用的 rpm 数据来源：
    - 优先尝试解析 rpmdb 文件（如 `/var/lib/rpm/Packages`、`/var/lib/rpm/Packages.db` 等）；
    - 如镜像中提供 `rpm -qa` 结果文件或 manifest，可视为补充路径（非必选）；
  - `RedHatAnalyzer.Analyze()`：
    - 解析 rpmdb，提取包名、EVRA（Epoch:Version-Release.Arch）、source rpm、repo 等关键信息；
    - 映射为内部 `PackageInfo` 列表，保留原始版本串，用于后续版本比较；
- analyzer 工厂：[`internal/analyzer/analyzer.go`](internal/analyzer/analyzer.go:1)
  - 在 `NewAnalyzerFactory(osResult, fs)` 中增加 Red Hat 分支：
    - `Family == redhat` 时返回 `RedHatAnalyzer` 实例；

#### 2. inventory 层扩展：rpm 包与 Red Hat family

- 统一清单模型：[`internal/inventory/types.go`](internal/inventory/types.go:1)
  - `OS` 结构：
    - `Family` 增加 `redhat` 选项；
    - 可选添加 `Variant` 或 `Distro` 字段，表达 rhel/rocky/almalinux 等具体发行版；
  - `Package` 结构：
    - `Type` 增加 `rpm`；
    - 保留 `Arch`、`Source`、`Repository` 等字段，用于表达 rpm 包来源；
- inventory 构建：[`internal/inventory/builder.go`](internal/inventory/builder.go:1)
  - `Build()`：
    - 在 OS family 分支中增加 Red Hat 路径：
      - `Family == redhat` → 调用 `RedHatAnalyzer`，并将返回的 `PackageInfo` 映射为 `Package{Type: PkgTypeRPM}`；
    - 确保对不支持的 family 仍返回“暂不支持的 OS 家族”错误；

#### 3. vulndb 扩展：Red Hat 系漏洞源与模型对齐(NOT TODO)

- 漏洞源选择与工厂：[`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1)
  - 为 `SourceID` 增加 Red Hat 系标识：
    - 如 `redhat_oval`、`rocky_oval`、`almalinux_oval` 等；
  - `NewFetcher` 支持上述 source，返回对应 fetcher；
- Red Hat OVAL 数据拉取：[`internal/fetcher/redhat.go`](internal/fetcher/redhat.go:1)
  - 实现 `RedHatFetcher`：
    - 从 Red Hat 官方公开 OVAL 源（或本地缓存）拉取漏洞数据；
    - 支持基础重试与本地缓存（落盘到如 `./data/redhat/` 目录）；
    - 将下载结果封装为 `RawAdvisory`，`Source` 标记为 `redhat_oval`；
- 统一模型映射：[`internal/vulndb/types.go`](internal/vulndb/types.go:1)
  - 使用现有 `Vulnerability`、`AffectedPackage`、`PackageKey`、`MatchedVuln` 表达 Red Hat 记录：
    - `AffectedPackage.Ecosystem` 使用 `rpm`；
    - `OSFamily` 使用 `redhat`，`OSVersion` 存储主版本信息（如 `8`、`9`）；
  - 在解析层（如 [`internal/fetcher/parser/redhat.go`](internal/fetcher/parser/redhat.go:1)）：
    - 将 OVAL/安全公告字段映射到统一模型；
    - 解析 affected release / product name 到 OSVersion 或 Variant 信息。

#### 4. matcher 扩展：rpm 版本比较与 Red Hat 匹配逻辑

- 统一入口：[`internal/matcher/matcher.go`](internal/matcher/matcher.go:1)
  - 在 OS family 分发逻辑中增加 `redhat` 分支：
    - `Family == redhat` 时调用 `RedHatMatcher`；
- Red Hat 匹配实现：[`internal/matcher/redhat.go`](internal/matcher/redhat.go:1)
  - `RedHatMatcher.MatchInventory`：
    - 遍历 `Inventory.Packages` 中 `Type == rpm` 的包；
    - 构造 `PackageKey`：
      - `PackageName` 来自 rpm 名；
      - `PackageVersion` 使用 EVR（或简化后的版本）；
      - `OSFamily` 为 `redhat`，`OSVersion` 为主版本号；
    - 通过 `vulndb.FindVulnsForPackage` 查询潜在受影响记录；
    - 使用 rpm 版本比较逻辑判断是否落入影响范围（如 `>=`、`<=`、`<` 等）；
  - rpm 版本比较工具：[`internal/matcher/util.go`](internal/matcher/util.go:1)
    - 实现或集成符合 rpmvercmp 语义的比较函数 `compareRPMVersion(a, b string) int`；
    - `matchRPMVersion(constraint string, version string) bool` 支持常见前缀操作符；

#### 5. report 与 CLI：统一多发行版输出

- 报告结构：[`internal/report/types.go`](internal/report/types.go:1)
  - 确认 `VulnReport.OS` 与 `PackageVulns` 已能表达 `Family == redhat` 与 `Type == rpm`；
  - 如有需要，在 OS 视图中增加 `Variant` 字段，用于展示 rhel/rocky/almalinux 等；
- JSON 与表格输出：[`internal/report/json.go`](internal/report/json.go:1)，[`internal/report/table.go`](internal/report/table.go:1)
  - 保持现有字段结构不变，仅在值层区分 `redhat` family；
  - 在表格中可选增加一列 Distro 或在 OS 信息区展示 Red Hat 发行版；
- CLI 集成：[`cmd/package.go`](cmd/package.go:1)，[`cmd/scan.go`](cmd/scan.go:1)，[`cmd/vulndb.go`](cmd/vulndb.go:1)
  - `loupe package`、`loupe scan` 对 Red Hat-like 镜像无需额外参数；
  - `loupe vulndb fetch --source redhat_oval` 支持拉取 Red Hat 系漏洞数据；
  - 帮助文档中将支持的 OS 列表更新为“Alpine、Debian、Ubuntu、RedHat-like”。

#### 6. 端到端流程与 Mermaid

- 增加 Red Hat family 后的整体数据流：

```mermaid
flowchart LR
    A[输入 OCI tar 文件] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 检测 OS family]
    D --> D1[analyzer Alpine 分支处理 apk 包]
    D --> D2[analyzer Debian 分支处理 dpkg 包]
    D --> D3[analyzer Ubuntu 分支处理 dpkg 包]
    D --> D4[analyzer RedHat 分支处理 rpm 包]
    D1 --> E[inventory 构建统一清单]
    D2 --> E
    D3 --> E
    D4 --> E
    E --> F[matcher 根据 OS family 选择匹配策略]
    F --> G[vulndb 查询受影响记录 覆盖 apk deb rpm 生态]
    G --> H[matcher 聚合生成漏洞命中列表]
    E --> I[report 组合 inventory 和漏洞命中]
    H --> I
    I --> J[JSON 或表格输出统一扫描报告]
```

#### 7. 测试与示例

- 测试数据准备：
  - 在 `testdata/redhat/` 下放置：
    - `rhel-8-sample.tar`：包含少量已知 rpm 包的 RHEL 或兼容发行版 rootfs；
    - `rhel-9-sample.tar` 或 `rocky-9-sample.tar`：用于多版本验证；
    - 对应的样本 OVAL/安全数据源（如 `redhat-oval-sample.xml` 或转换后的 JSON），用于构建 `vuln-test-redhat.db`；
- 单元测试：
  - analyzer：
    - 针对虚构的 `/etc/os-release` 内容验证 Red Hat family 识别与字段映射（[`internal/analyzer/redhat.go`](internal/analyzer/redhat.go:1)）；
    - 针对简化的 rpmdb 样本验证包解析逻辑；
  - vulndb：
    - 针对 Red Hat OVAL/JSON 样本验证解析与入库逻辑（[`internal/fetcher/parser/redhat.go`](internal/fetcher/parser/redhat.go:1)，[`internal/vulndb/vulndb.go`](internal/vulndb/vulndb.go:1)）；
  - matcher：
    - 构造 Red Hat `Inventory` 与对应 `MatchedVuln` 样本，验证 rpm 版本比较与匹配逻辑（[`internal/matcher/redhat.go`](internal/matcher/redhat.go:1)）；
  - report：
    - 验证在 Red Hat 场景下 JSON 与表格输出结构与字段完整性（[`internal/report/json.go`](internal/report/json.go:1)，[`internal/report/table.go`](internal/report/table.go:1)）。
- 端到端测试示例：
  - `loupe package -i testdata/redhat/rhel-8-sample.tar -o json`：
    - 校验 OS family 为 `redhat`，包列表包含预期 rpm 包；
  - `loupe vulndb init -d testdata/redhat/vuln-test-redhat.db`；
  - `loupe vulndb fetch --source redhat_oval -d testdata/redhat/vuln-test-redhat.db`：
    - 校验 DB 中存在与样本包对应的 Red Hat 漏洞记录；
  - `loupe scan -i testdata/redhat/rhel-8-sample.tar -d testdata/redhat/vuln-test-redhat.db -o json`：
    - 校验漏洞条目数量与关键字段；
  - `loupe scan -i testdata/redhat/rhel-8-sample.tar -d testdata/redhat/vuln-test-redhat.db -o table`：
    - 校验表格输出包含预期漏洞 ID、包名与严重等级。

### 阶段内里程碑

- **M0：Red Hat 系 OS 识别与软件清单支持**
  - analyzer 能识别 Red Hat family 与版本；
  - 能解析 rpmdb 或等价数据源并构建 rpm 包清单；
  - `loupe package -i rhel.tar -o json` 输出 Red Hat OS + 包列表。

- **M1：Red Hat 漏洞数据库与匹配打通**
  - vulndb 接入至少一个 Red Hat 系漏洞源（如 Red Hat OVAL），完成解析与入库；
  - matcher 能对 Red Hat `Inventory` 中的 rpm 包调用 `FindVulnsForPackage` 并返回 `MatchedVuln`；
  - 针对样本镜像与样本 DB 的测试验证基本漏洞匹配能力。

- **M2：多发行版统一扫描体验（包含 Red Hat 系）**
  - CLI 与报告层在用户视角下对 Alpine/Debian/Ubuntu/RedHat-like 行为一致，仅 OS family 与发行版信息不同；
  - 支持在同一 CLI 与报告格式下查看多发行版的漏洞结果，并能从字段中辨识 Red Hat 发行版；
  - 对 Red Hat 场景下的错误与边界情况（如缺失 rpmdb、无 Red Hat 漏洞数据、OVAL 源不可用等）提供清晰提示。