# Phase 6 - Runtime Image Provider (Docker & containerd)

> 目标：引入与 Docker / containerd 运行时的直接交互能力，从运行时获取镜像数据（层/内容），并转换为 Loupe 现有扫描管线可消费的文件系统视图，实现“无需提前导出 tar、无需访问远端 registry”的本地运行时镜像扫描。
>
> 本阶段的核心是新增/完善 **runtime provider**（Docker / containerd），并将其无缝接入现有链路：`provider` → `extract` → `inventory` → `analyzer` → `matcher` → `report`。

## 1. 范围（Scope）

### 1.1 包含

- **运行时输入能力**
  - Docker：通过 Docker Engine socket（常见为 `/var/run/docker.sock`）读取本地镜像数据
  - containerd：通过 containerd socket（常见为 `/run/containerd/containerd.sock`）读取本地镜像内容
- **镜像引用解析**：支持 `repo/name:tag`、`repo/name@sha256:digest` 等常见形式（以代码实现为准）
- **Provider 抽象落地**：将运行时镜像映射为可被 `internal/extract` 使用的 FS 视图（如 `internal/extract/fsview`）
- **CLI 接入**：在 `loupe scan` 中支持选择运行时、指定 socket、指定镜像引用
- **错误与可诊断**：权限不足、daemon 未启动、镜像不存在、内容损坏等场景给出可操作提示
- **最小回归**：provider 关键逻辑有单测；在具备运行时环境时可做 smoke test

### 1.2 不包含

- 持续监听运行时事件、做常驻扫描服务
- 全面覆盖所有 CRI/runtime（除非近期提交已开始引入）
- 大规模重构 analyzer/matcher（以接入 runtime provider 为主）

## 2. 背景与依据（基于近期提交）

近期提交体现出从“离线输入（目录/tar）”扩展到“运行时直连（Docker/containerd）”的需求：

- `internal/provider` 出现/强化与 docker/containerd 相关的实现路径
- `internal/extract`/`fsview` 被用于承接从层/内容构建文件系统视图
- `cmd/scan.go`、`internal/app/scan.go` 等入口开始支持新的输入类型/参数

因此 Phase 6 明确以“运行时镜像扫描”作为主线交付。

## 3. 阶段内里程碑（Milestones）

### M0：镜像来源接口整理

- [ ] provider 与 app 层对 tar/docker/containerd 的抽象稳定
- [ ] CLI 与 app 层之间的参数传递路径清晰，错误提示明确

### M1：containerd Provider 打通

- [ ] 连接 containerd socket，支持配置 socket 路径
- [ ] 支持通过 image reference 定位镜像并读取内容/层
- [ ] 将内容映射为可扫描 FS 视图，并跑通后续 inventory/analyzer/matcher/report

**涉及模块（以实现为准）**
- `internal/provider/*`
- `internal/extract/*`

**验收要点**
- 在安装 containerd 的主机上，可扫描本地镜像并生成报告
- 错误信息包含：socket 路径、镜像引用、建议动作

### M2：Docker Provider 打通

- [ ] 连接 Docker socket（默认 `/var/run/docker.sock`，可配置）
- [ ] 支持通过 tag/digest 定位镜像并读取层/文件系统
- [ ] 处理 rootless/权限不足等常见差异，提供明确提示

**涉及模块（以实现为准）**
- `internal/provider/*`
- `internal/extract/*`

**验收要点**
- 在安装 Docker 的主机上，可扫描本地镜像并生成报告
- 对 daemon 未启动/权限不足场景提示清晰（可操作）

### M3：多发行版 + 多来源端到端验证

- [ ] 针对至少 1 个 Alpine / 1 个 Debian / 1 个 Ubuntu / 1 个 RedHat 系镜像：
  - [ ] 通过 tar 与 docker 两种方式执行 `package` 与 `scan`
  - [ ]（如已实现 containerd）通过 containerd 方式执行 `package` 与 `scan`
- [ ] 验证结果在语义上的一致性（允许个别字段差异，但不影响扫描结论）

### M4：文档与帮助统一

- [ ] `README.md` 与 `loupe --help` / `loupe <subcommand> --help` 描述一致
- [ ] `README.md` 明确支持的镜像来源与 OS family

### M5：日志与调试体验

- [ ] 将 `--debug` 视为稳定接口：开启后输出 provider/analyzer/matcher/vulndb 关键步骤日志
- [ ] 关闭 `--debug` 时保持简洁，适合批量运行与 CI

**涉及模块**
- 日志实现：`internal/logger/logger.go`
- 根命令：`cmd/command.go`

## 4. 交付物（Deliverables）

- 运行时 provider：Docker 与 containerd（新增或完善）
- CLI 接入与文档（README）
- 最小测试集（provider 单测 + 可选 smoke）

## 5. 验收标准（Acceptance Criteria）

1. **CLI 与 README 一致性**
   - `README.md` 中列出的命令/参数/示例与实际 `--help` 输出一致
   - 所有示例在满足前置条件后可直接运行：
     - `loupe vulndb init/fetch/stats`
     - `loupe package` / `loupe scan`（对 tar 与 docker；如支持再包含 containerd）

2. **镜像来源行为稳定**
   - 对同一镜像：使用 tar 与 docker 两种方式解析时，OS 信息与包清单在语义上等价
   - 对错误场景：缺失 tar、镜像不存在、socket 权限不足等错误信息清晰可读

3. **多发行版统一体验**
   - 对 Alpine/Debian/Ubuntu/RedHat 系镜像：
     - `loupe package` 稳定输出 inventory
     - `loupe scan` 稳定输出漏洞报告
   - 报告层不需要针对单一发行版做特例处理

4. **日志与调试**
   - 开启 `--debug` 时能看到关键调用链步骤
   - 关闭 `--debug` 时日志简洁

## 6. 风险与缓解（Risks & Mitigations）

- **运行时 API / 版本差异**：不同版本 Docker/containerd 行为差异
  - 缓解：能力探测；清晰的最低支持版本说明；socket 路径可配置
- **权限与安全**：docker.sock/containerd.sock 通常等价高权限
  - 缓解：文档明确风险；尽量只读访问；给出最小权限建议
- **性能与磁盘占用**：层展开/构建 FS 可能开销大
  - 缓解：尽量复用本地 content store；提供缓存与清理策略（或文档说明）

## 7. 后续工作（Phase 7 候选）

- CRI 场景支持（Kubernetes 节点），按 workload 扫描
- 输出 SBOM（CycloneDX/SPDX）并与漏洞结果关联
- CI 友好策略：severity 阈值与退出码
- 性能优化：并发处理 layer、增量扫描、缓存命中率提升
