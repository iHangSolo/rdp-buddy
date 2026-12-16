<div align="center">

# RDP Buddy

**面向 libvirt/KVM 宿主机的 RDP 智能网关与虚拟机电源管家**

连接即唤醒 · 空闲即休眠 · 暴力破解自动封禁 · 一切尽在 Web 控制台

[![Platform](https://img.shields.io/badge/platform-Linux%20%2B%20libvirt%2FKVM-blue)](https://libvirt.org)
[![Python](https://img.shields.io/badge/python-3.12+-3776AB?logo=python&logoColor=white)](https://www.python.org)
[![Flask](https://img.shields.io/badge/flask-3.x-000000?logo=flask)](https://flask.palletsprojects.com)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<img src="docs/screenshots/overview.png" alt="RDP Buddy 概览" width="900">

</div>

## 这是什么

RDP Buddy 是一个运行在 libvirt/KVM 宿主机上的自托管工具：它为每台 Windows 虚拟机提供一个独立的 RDP 代理端口，在你连接时**自动唤醒**虚拟机，空闲时**自动挂起**，并内置基于流量特征的**防暴力破解**机制。所有状态、配置、日志和安全事件都通过一个 Web 控制台管理。

如果你在家用服务器或小型机房里跑 Windows 虚拟机，又经常需要远程桌面，大概会遇到这些问题：

- **VM 24 小时开着费电，关了又连不上** —— 先得 SSH 到宿主机手动开机
- **RDP 端口一暴露就被全网扫描器轰炸** —— 噪音连接挤爆日志，暴力破解防不胜防
- **扫描噪声干扰电源管理** —— 噪声连接误唤醒 VM，或让空闲检测以为"还有人在用"而拒绝挂起
- **Windows 时钟漂移导致 RDP 认证失败** —— 排查半天才发现是时间不对

RDP Buddy 就是为解决这几件事而生的。

## 核心特性

### ⚡ 连接即唤醒（Wake-on-Connect）
检测到 RDP 连接时自动恢复挂起（`virsh resume`）或启动关机（`virsh start`）的虚拟机。VM 平时休眠省电，用的时候直接连，等几秒就进去了。

### 💤 空闲自动挂起
可配置的每台 VM 独立空闲超时。只有**真实代理流量**才会刷新活动时间——扫描噪声不会阻止休眠，也不会误判在线会话。还可以通过客户端脚本在 RDP 断开时立即挂起。

### 🛡️ RDP 协议层过滤
三层协议校验（TPKT → X.224 CR → RDP Negotiation），在转发前拒绝非 RDP 流量。扫描器、爬虫、误连根本到不了虚拟机。

### 🔐 防暴力破解状态机
通过流量特征识别认证成败：失败认证进入宽限期观察，**5 分钟内失败 3 次自动封禁该 IP 60 分钟**（可调）；出现一次成功桌面会话立即清零该 IP 全部失败计数——不误伤输错密码的真人。支持白名单、封禁列表、一键清除。

### 📊 实时流量与连接追踪
每台 VM 的实时上下行速率、会话时长、双向字节统计。每条连接留有结构化 JSONL 追踪日志（连接阶段、耗时、字节数、关闭原因），便于事后分析。

### 🖥️ Windows 客户端脚本一键生成
下载 `.bat` 在虚拟机内以管理员运行，自动创建两个计划任务：**RDP 连接时 NTP 对时**（修复时钟漂移导致的认证失败）；**RDP 断开时回调挂起 VM**（带 token 鉴权）。

### 🔧 配置热生效
Web 界面改配置即时生效：新增 VM 自动开端口、删除 VM 自动关端口、改端口自动重绑。支持从 libvirt 域列表直接选取 VM、在线测试 virsh 连通性。

## 工作原理

```mermaid
flowchart LR
    A[RDP 客户端] -->|TCP :33890| B[RDP Buddy 代理]
    B --> C{RDP 协议校验}
    C -->|非 RDP 流量| X[直接断开]
    C -->|通过| D{安全状态机}
    D -->|IP 已封禁| Y[拒绝连接 / 拒绝唤醒]
    D -->|放行| E{VM 状态}
    E -->|挂起 / 关机| F[virsh resume / start]
    E -->|运行中| G[转发到 VM]
    F --> G
    G --> H[(Windows VM :3389)]

    I[空闲检测] -->|超时且无活跃连接| J[virsh suspend / managedsave]
    H -.RDP 断开回调.-> J
```

## 快速开始

### 前置要求

- 一台运行 **libvirt/KVM** 的 Linux 宿主机（虚拟机用 `virsh` 可管理）
- Docker + Docker Compose

### 源码构建

```bash
git clone https://github.com/iHangSolo/rdp-buddy.git
cd rdp-buddy
docker compose up -d --build
```

compose 配置（按需修改 `docker-compose.yml`）：

```yaml
services:
  rdp-buddy:
    build: .
    network_mode: "host"          
    environment:
      - TZ=Asia/Shanghai
      - WEB_PORT=9090             # Web 控制台端口
      - WEB_USERNAME=${WEB_USERNAME:-}   # 可选；留空时首次启动自动生成 admin 密码并打印日志
      - WEB_PASSWORD=${WEB_PASSWORD:-}
    volumes:
      - /var/run/libvirt/libvirt-sock:/var/run/libvirt/libvirt-sock   # 配置宿主机libvirt-sock
      - ./data:/app/data          # 持久化:配置/日志/连接追踪持久化
    restart: unless-stopped
```

### 从 Docker Hub 镜像部署（推荐，无需本地构建）

镜像已发布到 Docker Hub：[`yuhang1/rdp-buddy`](https://hub.docker.com/r/yuhang1/rdp-buddy)，支持 `linux/amd64` + `linux/arm64` 多架构，宿主机执行 `docker pull` 会自动选对的。

不想 `git clone` + 本地构建，直接拉镜像起容器即可。把下面内容存成 `docker-compose.yml`：

```yaml
services:
  rdp-buddy:
    image: yuhang1/rdp-buddy:latest   
    container_name: rdp-buddy
    network_mode: "host"               
    environment:
      - TZ=Asia/Shanghai
      - WEB_PORT=9090                 # Web 控制台端口（优先于 config.json）
      - WEB_USERNAME=${WEB_USERNAME:-}   # 可选；留空时首次启动自动生成 admin 密码并打印日志
      - WEB_PASSWORD=${WEB_PASSWORD:-}
    volumes:
      - /var/run/libvirt/libvirt-sock:/var/run/libvirt/libvirt-sock   # 配置宿主机libvirt-sock
      - ./data:/app/data              # 持久化:配置/日志/连接追踪持久化
    restart: unless-stopped
```

然后在同目录执行：

```bash
docker compose up -d
```

> 仓库内也附了示例 [`docker-compose.hub.yml`](docker-compose.hub.yml)

> 镜像由 GitHub Actions 自动构建发布：推送代码到 `main` 或创建 `v*` 标签后，会触发多架构（amd64/arm64）构建并推送 `yuhang1/rdp-buddy:latest`。

### 初次配置

1. 打开 Web 控制台 `http://<宿主机IP>:9090`
2. 首次启动会自动生成 `admin` 账号和随机密码并打印到容器日志（`docker logs rdp-buddy`）；也可通过 `WEB_USERNAME` / `WEB_PASSWORD` 环境变量预设，或登录后在 **系统设置** 中修改凭据/显式关闭鉴权
3. 添加虚拟机：填名称、IP、代理端口，或在「虚拟机配置」页直接从 libvirt 域列表选择
4. 在 VM 卡片上点「下载脚本」，把 `.bat` 拷贝进 Windows 虚拟机，**右键以管理员身份运行**
5. 完成。平时 VM 挂起，`mstsc` 连代理端口自动唤醒；断开即挂起（或等空闲超时）

## 配置说明

所有配置存于 `/app/data/config.json`，Web 界面可视化编辑。

### 虚拟机字段

| 字段 | 说明 | 默认值 |
|---|---|---|
| `id` | 唯一标识（字母数字/中划线/下划线） | `vm1` |
| `name` | libvirt 域名称 | `my-vm` |
| `ip` | 虚拟机内网 IP | `192.168.123.241` |
| `vm_port` | 虚拟机内 RDP 端口 | `3389` |
| `rdp_port` | 对外代理监听端口 | `33890` |
| `suspend_mode` | 休眠模式：`suspend`（内存挂起，秒级恢复）/ `managedsave`（存盘，省电） | `suspend` |
| `auto_wake` | 连接时自动唤醒 | `true` |
| `rdp_filter` | RDP 协议过滤总开关 | `true` |
| `rdp_filter_checks` | 分项校验：`tpkt` / `x224` / `negotiation` | 前两项开 |
| `idle_timeout` | 空闲自动挂起（分钟，0 关闭） | `0` |

### 安全参数

| 字段 | 说明 | 默认值 |
|---|---|---|
| `enabled` | 安全状态机开关 | `true` |
| `auth_phase_max_s2c_bytes` | 服务端回包 ≤ 此值视为「认证阶段」 | `32768` |
| `desktop_success_min_s2c_bytes` | 服务端回包 ≥ 此值视为「成功桌面会话」 | `262144` |
| `pending_grace_seconds` | 失败认证宽限期（秒） | `45` |
| `failed_auth_window_minutes` | 失败计数窗口（分钟） | `5` |
| `failed_auth_ban_threshold` | 窗口内失败 N 次触发封禁 | `3` |
| `ban_minutes` | 封禁时长（分钟） | `60` |
| `whitelist` | 白名单 IP 列表 | `[]` |

### 全局与环境变量

| 配置/变量 | 说明 |
|---|---|
| `libvirt_uri` | libvirt 连接 URI，默认 `qemu:///system` |
| `web_port` / `WEB_PORT` | Web 控制台端口（环境变量优先） |
| `web_host` | 对外展示的宿主机地址（用于生成脚本，留空自动探测） |
| `web_username` / `web_password` | Web 控制台 Basic Auth；首次启动自动生成，显式清空则关闭鉴权；支持 `WEB_USERNAME` / `WEB_PASSWORD` 环境变量 |
| `sleep_token` | `/sleep` 回调令牌，**首次启动自动生成** |
| `CONFIG_PATH` / `LOG_PATH` / `TRACE_PATH` | 各数据文件路径（默认 `/app/data/` 下） |
| `INITIAL_PAYLOAD_FIRST_TIMEOUT` / `INITIAL_PAYLOAD_LINGER_TIMEOUT` | 首包等待参数，避免把慢启动误判为空连接 |

## Web API 概览

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/` | Basic | Web 控制台 |
| GET/POST | `/api/config` | Basic | 读取 / 保存全部配置（保存即生效） |
| POST | `/api/config/reset` | Basic | 恢复默认配置 |
| POST | `/api/config/test-virsh` | Basic | 测试 libvirt 连通性 |
| POST | `/api/config/list-domains` | Basic | 列出 libvirt 域（名称/状态/IP） |
| GET | `/api/vm/<id>/state` | Basic | VM 状态、活跃连接、实时流量 |
| POST | `/api/vm/<id>/wake` / `sleep` | Basic | 手动唤醒 / 挂起 |
| GET | `/api/vm/<id>/script` | Basic | 下载 Windows 客户端 `.bat` |
| GET | `/api/logs` | Basic | 日志查询（类型/分类/VM/IP/关键词过滤） |
| GET | `/api/security/runtime` | Basic | 安全状态快照（IP 状态/封禁/失败计数） |
| POST | `/api/security/ip-action` | Basic | 清除单个 IP 或全部安全状态 |
| GET/POST | `/sleep?vm=<id>&token=<t>` | Token | 客户端脚本回调挂起（兼容计划任务） |

## 界面预览

| 安全控制台 | 虚拟机配置 |
|---|---|
| <img src="docs/screenshots/security.png" alt="安全控制台" width="440"> | <img src="docs/screenshots/vm-config.png" alt="虚拟机配置" width="440"> |
| IP 状态追踪、成功桌面会话豁免、自动封禁与阈值展示 | VM 字段编辑、协议过滤分项开关、libvirt 域选择器 |

## 项目结构

```
├── app.py                 # Flask 入口：路由、Basic Auth、同源校验、维护循环
├── proxy.py               # RDP 代理：多 VM 监听、会话编排、流量转发、空闲检测
├── vm_runtime.py          # VM 运行时状态：活跃连接、连接槽位、唤醒锁、实时流量
├── security.py            # 安全状态机：认证成败判定、失败计数、IP 封禁
├── virsh.py               # virsh 封装：唤醒/挂起/域信息查询
├── config.py              # 配置加载/校验/迁移/环境变量覆盖
├── logs.py                # JSONL 日志持久化与筛选
├── connection_traces.py   # 每连接一条的结构化追踪日志
├── rdp_protocol.py        # 无状态 RDP 协议校验（TPKT / X.224 / Negotiation）
├── bat_generator.py       # Windows 客户端 .bat 计划任务脚本生成器
├── storage.py             # 原子文件写入、JSONL 存储与环境变量解析
├── templates/index.html   # Web 控制台（单页入口）
├── static/styles.css      # 控制台样式表
├── static/utils.js        # 前端安全转义/格式化等公共工具
├── static/js/             # 零构建 ES 模块前端（state/api/main 与各页面）
├── requirements.txt       # Python 依赖（Flask 版本锁定）
├── tests/                 # 离线单元测试（后端 + 前端工具）
├── .github/workflows/     # CI 与 Docker Hub 自动构建发布
├── Dockerfile
├── docker-compose.yml
└── docker-compose.hub.yml
```

## 注意事项

- **仅支持 Linux + libvirt/KVM 宿主机**：容器需挂载 `libvirt-sock` 并使用 host 网络；不支持 macOS/Windows 上的 Docker Desktop
- **首次启动自动生成随机管理员密码**并打印到容器日志；对外暴露前请妥善保存并修改凭据
- 容器以 root 运行（访问 libvirt socket 所需），请评估暴露面
- 空闲检测基于**真实转发流量**，不猜测残留连接，避免误挂起长时间在线会话

---

## English

**RDP Buddy is a self-hosted RDP gateway and VM power manager for libvirt/KVM hosts.**

It gives each Windows VM a dedicated RDP proxy port, **wakes the VM on connect** (resume/start), **suspends it when idle**, and **auto-bans brute-force scanners** by analyzing traffic patterns — all managed through a web console.

- **Wake-on-Connect** — suspended VMs resume automatically when you connect; no more SSH-ing into the host to power on
- **Idle auto-suspend** — per-VM idle timeout driven by real proxied traffic only, so scanner noise never blocks sleep
- **RDP protocol filtering** — TPKT / X.224 / RDP negotiation validation rejects non-RDP traffic before it reaches the VM
- **Anti-bruteforce state machine** — N failed auth attempts within a time window bans the IP; one successful desktop session resets its record (no false positives on real users)
- **Live traffic & connection tracing** — per-VM real-time rates and structured per-connection JSONL traces
- **Windows client script** — one-click `.bat` that creates scheduled tasks to NTP-sync on RDP connect and suspend the VM on disconnect
- **Hot-reload config** — listener ports are reconciled live when VMs are added, removed, or re-ported

**Requirements:** Linux host with libvirt/KVM, Docker with host networking and the libvirt socket mounted. On first start an `admin` password is generated and printed to container logs; set `WEB_USERNAME` / `WEB_PASSWORD` or change credentials in System Settings before exposing the console.

## License

[MIT](LICENSE)
