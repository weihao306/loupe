## 阶段 4

### 目标

在阶段 0/1/2/3 能力基础上，新增对 Ubuntu 系统的完整支持，实现 Ubuntu 镜像的软件清单与漏洞扫描闭环，且基于 Ubuntu 官方安全数据源（如 OSV/OVAL/USN）区分不同 Ubuntu 发行版与 LTS 版本：

- 输入：包含 Ubuntu rootfs 的本地 OCI tar 镜像；
- 处理：
  - 识别 Ubuntu OS family、发行版代号与版本（如 20.04 focal、22.04 jammy，区分 LTS/非 LTS）；
  - 解析 dpkg 包数据库，构建统一包清单；
  - 从扩展后的 vulndb 中查询 Ubuntu 专属漏洞记录，并结合 Debian/NVD 等通用源；
  - 基于 Ubuntu 版本与仓库通道（security/updates/proposed 等）完成漏洞匹配；
- 输出：以 JSON/表格形式统一展示 Alpine + Debian + Ubuntu 的漏洞扫描结果，CLI 与报告格式复用现有设计。

### 范围

**范围内：**

- Ubuntu OS 识别与发行版元信息：
  - 基于 `/etc/os-release`、`/etc/lsb-release` 等文件识别 `Family == ubuntu`，解析 `Version`、`Codename`（如 focal、jammy）与 LTS 标记；
- Ubuntu dpkg 包清单构建：
  - 复用 Debian dpkg 解析逻辑，必要时扩展字段以表达 Ubuntu 仓库与构建来源；
- vulndb 层接入 Ubuntu 官方漏洞源：
  - 基于 Ubuntu OSV 数据或 Ubuntu OVAL/USN 源，新增 Ubuntu 相关 fetcher 与 parser；
  - 在统一数据模型下表达 Ubuntu 特有字段（发行版、组件、pocket 等）；
- matcher 扩展：
  - 在 `OS.Family == ubuntu` 的场景下，结合 Ubuntu 版本与 LTS 策略进行漏洞匹配；
  - 处理 Ubuntu 分支（release pocket/security pocket）对漏洞可见性的影响，至少在模型层留出扩展空间；
- CLI 与报告：
  - 复用 `loupe package` 与 `loupe scan` 能力，对 Ubuntu 镜像进行扫描；
  - 报告输出 JSON/表格在字段上统一表达 Alpine/Debian/Ubuntu。

**不在范围内：**

- 不支持 rpm、apk、deb 之外的其他包管理器（如 pacman、emerge 等）；
- 不支持容器运行时内在线上环境扫描，仅针对离线 OCI tar 镜像；
- 不实现复杂的 Ubuntu Pro / ESM 授权与订阅状态检测，仅基于公开漏洞数据进行评估；
- 不实现完全覆盖 Ubuntu OVAL 规则的系统本地合规评估，仅基于包+版本的匹配；
- 不处理多发行版混合 rootfs 场景（假设一个镜像只包含一个主 OS）；
- 不做策略基线、风险评分与修复编排等高级能力。

### 验收标准

- 对典型 Ubuntu 镜像（如基于 ubuntu:20.04、ubuntu:22.04 的 rootfs OCI tar）：
  - `loupe package -i ubuntu.tar -o json` 能输出包含 OS 与 dpkg 包的软件清单，`os.family` 为 `ubuntu`；
  - `loupe package -i ubuntu.tar --with-vuln -d vuln.db -o json` 能输出漏洞列表，字段与 Alpine/Debian 模式保持一致；
  - `loupe scan -i ubuntu.tar -d vuln.db -o table`（如已实现 `scan` 命令）能输出表格形式的漏洞报告；
- OS 识别与发行版信息：
  - 能通过 `/etc/os-release` 与 `/etc/lsb-release` 识别 family 为 `ubuntu`，解析 Version 与 Codename；
  - 能区分 LTS 与非 LTS 版本，在报告中展示该信息（如通过标签字段）；
- 包清单完整性：
  - 能从 `var/lib/dpkg/status` 等文件中解析出绝大多数已安装包，包含名称、版本、arch、源仓库（如 `main`、`universe`、`restricted`、`multiverse`）等；
- 漏洞匹配：
  - 至少接入一个 Ubuntu 官方来源的漏洞数据（如 Ubuntu OSV/OVAL/USN 派生数据），并将 deb 包与漏洞记录正确关联；
  - 在测试镜像中包含已知有 Ubuntu 安全公告的包时，能在报告中看到对应 Ubuntu 维度的漏洞记录；
  - 对于同一 CVE，如果同时存在通用（NVD/OSV）与 Ubuntu 专属记录，能在模型层表达并避免重复展示；
- 多发行版兼容：
  - 对 Alpine/Debian 镜像保持原有行为不变；
  - 在非 Alpine/非 Debian/非 Ubuntu 场景下，给出“暂不支持的 OS 家族”提示；
- 数据可追溯性：
  - 报告中对 Ubuntu 漏洞记录包含来源标识与可选的 USN / Ubuntu CVE 页面链接。

### 技术路径

#### 1. analyzer 层扩展：Ubuntu OS 与 dpkg 包

- 在 [`internal/analyzer`](internal/analyzer/types.go:1) 中：
  - 确认 `OSInfo` 结构支持 `Family == ubuntu`，并在注释中补充；
  - 如有需要，增加 `Codename` 字段，并确保能表达 Ubuntu 发行版代号；
- 新增 Ubuntu OS analyzer（[`internal/analyzer/ubuntu.go`](internal/analyzer/ubuntu.go:1)）：
  - 读取 `/etc/os-release`、`/etc/lsb-release`：
    - 优先使用 `ID`、`ID_LIKE`、`VERSION_ID`、`UBUNTU_CODENAME` 等字段；
    - 校验 `ID` 为 ubuntu，或 `ID_LIKE` 中包含 debian 且存在 `UBUNTU_CODENAME` 等 Ubuntu 特征；
  - 回退逻辑：在缺失部分字段时，尽可能从 `PRETTY_NAME` 或其他字段中解析版本；
  - 将结果映射为 `OSInfo`，`Family` 固定为 `ubuntu`，`Codename` 表示版本代号；
  - 与 Alpine/Debian OS analyzer 保持一致的错误语义（未知时返回“未识别 OS”而不是 panic）。
- Ubuntu dpkg 包 analyzer：
  - 在复用 Debian dpkg 分析器的基础上，视需要在 [`internal/analyzer/debian_packages.go`](internal/analyzer/debian_packages.go:1) 或新建 [`internal/analyzer/ubuntu_packages.go`](internal/analyzer/ubuntu_packages.go:1) 中：
    - 解析 `var/lib/dpkg/status`；
    - 支持提取 `Package`、`Version`、`Architecture`、`Status`、`Source`；
    - 如有额外的 Ubuntu 元数据（如 `Origin`、`Label`、`Suite`）可通过 `apt` 源信息引入，阶段 4 可先不强制实现，仅在模型中预留扩展字段。

#### 2. inventory 层扩展：Ubuntu family 支持

- 在 [`internal/inventory/types.go`](internal/inventory/types.go:1) 中：
  - 确认 `OS.Family` 包含 `ubuntu` 选项，并在注释中说明 Alpine/Debian/Ubuntu 对应关系；
  - 如 `OS` 模型尚未包含 `Codename` 或 `IsLTS` 等信息，可新增：
    - `Codename`：如 focal、jammy；
    - 可选 `Channel` 或 `Release` 字段，用于表达如 `20.04 LTS`；
  - 为 `Package.Type` 保持 `deb`（或 `dpkg`） 类型枚举，对 Debian 与 Ubuntu 复用，依靠 `OS.Family` 区分；
- 在 [`internal/inventory/builder.go`](internal/inventory/builder.go:1) 中：
  - 扩展 `BuildInventory` 逻辑：
    - 根据 analyzer 返回的 OS family，选择对应包 analyzer 流程；
    - `Family == alpine`：沿用 apk 分支；
    - `Family == debian`：调用 Debian dpkg analyzer；
    - `Family == ubuntu`：调用 Ubuntu dpkg analyzer（或共享 Debian analyzer），但在 OS 信息上保留 Ubuntu 特有字段；
  - 确保输出的 `Inventory` 在字段语义上对 Alpine/Debian/Ubuntu 一致。

#### 3. vulndb 扩展：Ubuntu 漏洞源与模型对齐

- 在 [`internal/fetcher/fetcher.go`](internal/fetcher/fetcher.go:1) 中：
  - 为 `SourceID` 增加 `ubuntu_osv`、`ubuntu_oval` 或通用 `ubuntu` 标识；
- 新增 Ubuntu 漏洞 fetcher：
  - 如采用 Ubuntu OSV 数据源：
    - 在 [`internal/fetcher/ubuntu_osv.go`](internal/fetcher/ubuntu_osv.go:1) 中：
      - 支持从 Ubuntu OSV JSON 源或 Git 仓库拉取 Ubuntu CVE 记录；
      - 复用现有 HTTP 客户端与缓存控制逻辑；
      - 输出 `RawAdvisory` 列表，并区分不同 Ubuntu 发行版（如 20.04/22.04）；
  - 如采用 Ubuntu OVAL 数据源（可选路径，阶段 4 可先聚焦 OSV）：
    - 在 [`internal/fetcher/ubuntu_oval.go`](internal/fetcher/ubuntu_oval.go:1) 中：
      - 拉取 Ubuntu OVAL XML/JSON 数据；
      - 转换为 `RawAdvisory`，供后续 parser 解析；
- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:1) 中：
  - 确认 `Ecosystem` 字段能表达 deb 包（复用 `deb` 或 `debian`）；
  - `OSFamily` 字段支持 `ubuntu`，并与 inventory 对齐；
  - 如有必要，为 Ubuntu 增加字段约定：
    - `Series`（如 focal、jammy）；
    - `Component`（如 main、universe）；
- 新增 Ubuntu 漏洞解析器：[`internal/vulndb/ubuntu.go`](internal/vulndb/ubuntu.go:1)：
  - 将 Ubuntu OSV/OVAL 数据解析为 `Vulnerability` 与 `AffectedPackage`：
    - 正确映射 Ubuntu 发行版（20.04、22.04 等）与包版本约束；
    - 记录 USN ID（如 USN-XXXX-Y）与 Ubuntu CVE 标识（如 UBUNTU-CVE-YYYY-NNNNN）；
    - 保证与 Alpine/Debian/NVD 场景共存，不破坏现有 schema；
  - 对于同一 CVE，允许存储多条记录（不同 source），通过 `Source` + `OSFamily` 做区分，并在报告层做去重或聚合。

#### 4. matcher 扩展：Ubuntu 版本与匹配逻辑

- 在 [`internal/matcher/matcher.go`](internal/matcher/matcher.go:1) 中：
  - 扩展 `Service` 逻辑，支持对 `OS.Family == ubuntu` 的 `Inventory` 执行匹配；
  - 对调用方接口保持不变（仍然只传入 `Inventory`），内部根据 `OS.Family` 选择 Ubuntu 分支实现；
- 在 [`internal/matcher/debian.go`](internal/matcher/debian.go:1) 与新建 [`internal/matcher/ubuntu.go`](internal/matcher/ubuntu.go:1) 中：
  - 在 Debian 版本比较的基础上，明确 Ubuntu 与 Debian 共享 dpkg 版本语义：
    - 继续复用 epoch/upstream/debian revision 的解析逻辑；
    - 支持 `<=`、`<`、`>=`、`>`、`=` 前缀；
    - 无法解析时保守认为“可能受影响”；
  - 在 Ubuntu 分支中，增加对发行版/series 的过滤：
    - 只有当 `Inventory.OS` 的版本或 codename 落入 `AffectedPackage` 描述的 Ubuntu 版本范围时才认为命中；
- 在 [`internal/vulndb/types.go`](internal/vulndb/types.go:107) 中：
  - 复用 `PackageKey` 与 `MatchedVuln` 结构；
  - 在注释中说明当 `OSFamily == ubuntu` 时，如何解读版本与发行版字段。

#### 5. report 与 CLI：统一多发行版输出

- 在 [`internal/report/types.go`](internal/report/types.go:1) 与相关实现中：
  - 确认 `VulnReport`、`PackageWithVulns` 结构无需因 Ubuntu 做大改动；
  - 保证能够清晰展示 OS family、version 与 codename（如 `ubuntu 22.04 jammy`）；
- 在 [`internal/report/json.go`](internal/report/json.go:1) 中：
  - 确保 JSON 输出中包含 `os.family`、`os.version`、`os.codename`（如新增字段）用于区分 Ubuntu 发行版；
  - 对 Ubuntu 漏洞记录增加 `source`、`usn`、`ubuntu_cve_id` 等字段（如通过扩展 `VulnEntry.Metadata`）；
- 在 [`internal/report/table.go`](internal/report/table.go:1) 中：
  - 表格输出中维持统一列结构，必要时在标题或 footer 中注明当前扫描 OS（包含 codename/LTS）；
  - 可选地增加一列“Distro”或通过前缀展示 `ubuntu-22.04` 等信息；
- 在 [`cmd/package.go`](cmd/package.go:1) 与 [`cmd/scan.go`](cmd/scan.go:1) 中：
  - CLI 行为保持不变，对 Ubuntu 镜像无需额外参数；
  - 帮助文档中将支持的 OS 列表更新为“Alpine、Debian、Ubuntu”。

#### 6. 端到端流程与 Mermaid

- 多发行版支持的数据流（加入 Ubuntu 分支）：

```mermaid
flowchart LR
    A[输入 OCI tar 文件] --> B[provider 解析镜像层]
    B --> C[extract 合成文件系统视图]
    C --> D[analyzer 检测 OS family]
    D --> D1[analyzer Alpine 分支处理 apk 包]
    D --> D2[analyzer Debian 分支处理 dpkg 包]
    D --> D3[analyzer Ubuntu 分支处理 dpkg 包并解析 codename]
    D1 --> E[inventory 构建统一清单]
    D2 --> E
    D3 --> E
    E --> F[matcher 按包构造查询键并选择对应 family 匹配逻辑]
    F --> G[vulndb 查询受影响记录 支持 apk deb 生态 以及 Ubuntu 专属源]
    G --> H[matcher 聚合生成漏洞命中列表]
    E --> I[report 组合 inventory 和漏洞命中]
    H --> I
    I --> J[JSON 或表格输出统一扫描报告]
```

#### 7. 测试与示例

- 准备测试数据：
  - 在 `testdata/ubuntu/` 下放置：
    - `ubuntu-20.04-sample.tar`：包含少量已知包的 Ubuntu 20.04 LTS rootfs；
    - `ubuntu-22.04-sample.tar`：包含少量已知包的 Ubuntu 22.04 LTS rootfs；
    - 对应的样本漏洞数据源（如 `ubuntu-osv-sample.json`），用于构建 `vuln-test-ubuntu.db`；
- 单元测试：
  - analyzer：
    - 针对虚构 `os-release` 与 `lsb-release` 内容，验证 Ubuntu OS family 识别、version 与 codename 映射；
    - 针对简化的 `var/lib/dpkg/status` 样本，验证包解析逻辑与与 Debian 兼容性；
  - vulndb：
    - 针对 Ubuntu OSV/OVAL 样本，验证解析与写入逻辑；
    - 验证在按 `PackageKey` 查询时能返回预期的 Ubuntu 漏洞记录；
  - matcher：
    - 构造 Ubuntu `Inventory` 与对应 `MatchedVuln` 样本，验证匹配与版本过滤、发行版过滤逻辑；
  - report：
    - 验证在 Ubuntu 场景下 JSON 与表格输出结构与字段（family/version/codename/source/usn）完整性；
- 端到端测试：
  - `loupe package -i testdata/ubuntu/ubuntu-20.04-sample.tar -o json`：
    - 校验 OS family 为 `ubuntu`，version/codename 正确，包列表包含预期 dpkg 包；
  - `loupe vulndb init -d testdata/ubuntu/vuln-test-ubuntu.db` + `loupe vulndb fetch --source ubuntu_osv -d testdata/ubuntu/vuln-test-ubuntu.db`：
    - 校验 DB 中存在与样本包对应的 Ubuntu 漏洞记录；
  - `loupe package -i testdata/ubuntu/ubuntu-20.04-sample.tar --with-vuln -d testdata/ubuntu/vuln-test-ubuntu.db -o json`：
    - 校验漏洞条目数量与关键字段（包含 Ubuntu 源字段）；
  - 如已实现 `scan` 命令：`loupe scan -i testdata/ubuntu/ubuntu-20.04-sample.tar -d testdata/ubuntu/vuln-test-ubuntu.db -o table`：
    - 校验表格输出包含预期漏洞 ID、包名、严重等级与 Ubuntu 发行版信息。

### 阶段内里程碑

- **M0：Ubuntu OS 识别与软件清单支持**
  - analyzer 能识别 Ubuntu OS family、version 与 codename；
  - 能解析 `var/lib/dpkg/status` 并构建 Ubuntu 包清单；
  - `loupe package -i ubuntu.tar -o json` 输出 Ubuntu OS + 包列表。

- **M1：Ubuntu 漏洞数据库与匹配**
  - vulndb 接入至少一个 Ubuntu 官方漏洞源（如 Ubuntu OSV），并完成解析与入库；
  - matcher 能对 Ubuntu `Inventory` 中的包调用 `FindVulnsForPackage` 并返回 `MatchedVuln`；
  - 在针对 Ubuntu 样本镜像与样本 DB 的测试中，验证基本漏洞匹配能力。

- **M2：多发行版统一扫描体验（包含 Ubuntu）**
  - CLI 与报告层在用户视角下对 Alpine/Debian/Ubuntu 行为一致，仅 OS family/version/codename 不同；
  - 支持在同一 CLI 与报告格式下查看多发行版的漏洞结果，并能从字段中辨识 Ubuntu 发行版；
  - 对 Ubuntu 场景下的错误与边界情况（如缺失 dpkg 状态文件、无 Ubuntu 漏洞数据、OSV/OVAL 源不可用等）提供清晰提示。