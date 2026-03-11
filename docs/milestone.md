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

- 命令行可执行：`loupe packages -i /path/to/alpine.tar -o json` 能正确运行，无 panic 或明显错误日志。
- 至少支持 `-o table` 和 `-o json` 两种输出格式，输出结构与字段定义稳定，可供后续阶段直接复用。
- 对一个典型的 alpine 镜像 tar 能识别出：
  - OS 名称、版本等基本信息；
  - 若干已安装包（包含名称、版本、arch、来源仓库等基础字段）。
- 对非预期输入（文件不存在、非 tar、tar 中无符合预期的 layer 结构）能给出清晰错误信息。

### 技术路径

结合项目结构（见 README）：

- [`cmd/`](cmd/main.go)
  - 增加 CLI 子命令（例如 `packages`），负责参数解析与调用内部 app。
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
  - `loupe packages`：针对镜像构建软件包清单。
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