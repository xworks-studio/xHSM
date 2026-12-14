# xhsm 用户操作手册

**xhsm**（`xhsm.exe`）是一个**单一可执行文件（内嵌 64/32 位代理 DLL）**的命令行工具，用于在**不打开 RDP 窗口**的情况下，将插在宿主机上的一根 **SafeNet eToken 5110+ FIPS**（或其他 PC/SC 智能卡）自动分发给同子网内的多台 Windows 虚拟机，供 **SafeNet Authentication Client (SAC)**、Windows 证书库、`SignTool`、浏览器等透明使用。

---

## 1. 交付产物与架构

整个系统只有 **1 个文件**：`dist\xhsm.exe`（约 3.5 MB，零运行库依赖，同时包含宿主机 Session 0 服务、自动发现、内嵌的 x64/x86 `WinSCard.dll` 代理及自检命令）。

```text
宿主机 (插物理 eToken 5110+ FIPS)               多台虚拟机 (同子网，无需开 RDP)
┌──────────────────────────────────┐          ┌──────────────────────────────────┐
│ xhsm host install                │          │ xhsm client install              │
│  └── Windows 服务: XHSMHost      │  UDP发现 │  └── 自动释放内嵌 x64/x86 DLL    │
│      运行在 Session 0 (抗 RDP 隔离)│◀────────▶│      替换 System32/SysWOW64      │
│      TCP 19876 + UDP 19877       │  TCP转发 │      保留原版 WinSCard_orig.dll  │
│      断线自动解锁 + FIPS PIN 熔断 │          │      SAC / CertPropSvc / SignTool│
└──────────────────────────────────┘          └──────────────────────────────────┘
```

### 环境要求
* **宿主机**：Windows 10 / 11 / Server 2016+（x64）；**不需要安装 SAC**，只需插好物理 Token（Windows 自带 USB CCID 驱动即可）。
* **虚拟机**：Windows 10 / 11 / Server 2016+；**需已安装 SafeNet SAC**，与宿主机在同一子网。

---

## 2. 快速上手（2 条命令完成全部部署）

### 第一步：宿主机（管理员 PowerShell / CMD）
把 `xhsm.exe` 拷到宿主机，插上物理 eToken 5110+ FIPS，执行：

```powershell
.\xhsm.exe host install
```
*(如需自定义子网密钥，加上 `--token "your-secret"`，宿主机和 VM 保持一致即可。)*

该命令会自动完成：
1. 交互询问 `Enable automatic Token PIN distribution to clients? [y/N]`：若输入 `y`，隐藏回显输入并确认 Token PIN，通过 **Windows DPAPI（机器级加密）** 保存在 `C:\ProgramData\xhsm\pin.dat`（仅 `SYSTEM` 与 `Administrators` 可读，无明文落盘）；也可用 `--pin` / `--no-pin` 非交互指定；
2. 将 `SCardSvr`、`ScDeviceEnum` 设为开机自启并启动；
3. 安装程序到 `C:\Program Files\xhsm\xhsm.exe`；
4. 自动配置宿主机防火墙放行 **TCP 19876** 与 **UDP 19877**（规则名 `XHSM-TCP` / `XHSM-UDP`）；
5. 注册并启动 **Session 0** Windows 服务 `XHSMHost`（开机自启 + 异常自动重启）；
6. 打印服务状态、Session ID 和启动日志。

> **重要说明**：正式使用时务必用 `xhsm host install` 以 **Session 0 服务**运行，不要在宿主机 RDP 桌面里手跑 `host run`——Windows 会把 RDP 会话的智能卡请求转向 RDP 客户端而屏蔽宿主机物理 USB 口。

---

### 第二步：每台虚拟机（管理员 PowerShell / CMD）
把**同一个** `xhsm.exe` 拷到虚拟机，执行：

```powershell
.\xhsm.exe client install
```
*(如果宿主机改了密钥，这里同样传 `--token "your-secret"`。)*

该命令会自动完成：
1. 生成配置 `C:\ProgramData\xhsm\client.ini`（默认 `host=auto` 同子网自动发现，**无需填宿主机 IP**）；
2. 停止 `XHSMClient`、`SACSrv` 与 `CertPropSvc`；
3. 自动接管权限，将原版 `System32\WinSCard.dll` 与 `SysWOW64\WinSCard.dll` 安全备份为 `WinSCard_orig.dll`（幂等，绝不覆盖已有原版备份）；
4. 从 `xhsm.exe` 内部释放 64/32 位代理 DLL 到系统目录；
5. 注册并启动 **Session 0 守护服务 `XHSMClient`**（如不需要自动填密码可加 `--no-autofill`）：该服务自动在每个活动交互桌面会话中静默拉起无窗口填充代理（支持提权后的 UAC 管理员弹窗），监测 `"Token Logon"` / `"令牌登录"` 弹窗并向宿主机实时拉取 PIN 自动填充回车（客户端绝不落盘明文密码）；
6. 重启 `CertPropSvc` 与 `SACSrv`，并自动跑一次跨机连通性、Auto-PIN 状态与 ATR 实卡自检。

> **建议**：首次部署完在 VM 桌面重开一次 `SACMonitor` 或重启一次 VM，确保所有已启动的常驻进程都加载新版代理 DLL。

---

## 3. 完整 CLI 命令速查

### 3.1 宿主机命令（`xhsm host ...`）

| 命令 | 说明 |
| :--- | :--- |
| `xhsm host install [flags]` | 安装并启动 `XHSMHost`（Session 0 Windows 服务）与防火墙规则 |
| `xhsm host uninstall [--purge]` | 停止并卸载服务与防火墙规则（`--purge` 同时删除日志目录） |
| `xhsm host start` | 启动服务 |
| `xhsm host stop` | 停止服务 |
| `xhsm host restart` | 重启服务（**触发 FIPS PIN 熔断后也用此命令复位**） |
| `xhsm host set-pin [--pin ...]` | 新增或更新 DPAPI 加密保存的 Token PIN（**实时生效，无需重启服务**） |
| `xhsm host clear-pin` | 关闭 PIN 下发并删除 `C:\ProgramData\xhsm\pin.dat`（**实时生效**） |
| `xhsm host status` | 查看服务状态、PID、Session ID、Auto-PIN 状态与最近日志 |
| `xhsm host logs [-n 30]` | 查看宿主机日志（`C:\ProgramData\xhsm\host.log`，满 10 MB 自动轮转） |
| `xhsm host run [--verbose]` | 前台运行模式（用于临时调试） |

**`xhsm host install` 常用参数**：
* `--token <密钥>`：预共享鉴权密钥（默认 `xhsm-subnet-default`）
* `--listen <地址>`：TCP 监听地址（默认 `0.0.0.0:19876`）
* `--discovery-port <端口>`：UDP 自动发现端口（默认 `19877`，`0` 关闭）
* `--min-pin-retries <N>`：FIPS PIN 防锁卡熔断阈值（默认 `2`，`0` 关闭）
* `--verbose`：开启详细日志
* `--skip-firewall`：跳过防火墙配置

---

### 3.2 客户端 / 虚拟机命令（`xhsm client ...`）

| 命令 | 说明 |
| :--- | :--- |
| `xhsm client install [flags]` | 一键部署内嵌代理 DLL、写配置、重启 SAC/CertPropSvc 并自检 |
| `xhsm client uninstall [--purge]` | 一键还原微软原版 `WinSCard.dll`（`--purge` 同时删除配置与日志） |
| `xhsm client enable` | 启用代理并重启 `SACSrv` / `CertPropSvc` |
| `xhsm client disable` | 临时直通原版 `WinSCard_orig.dll`（不卸载 DLL 即可快速关闭代理） |
| `xhsm client status` | 校验 `System32`/`SysWOW64` 代理 DLL SHA256、配置与 SAC 服务状态 |
| `xhsm client test [--certutil]` | 执行端到端实卡检测（自动发现 → Auto-PIN 状态 → 读卡器 → ATR → 事务锁，`--certutil` 顺带跑 `certutil -scinfo`） |
| `xhsm client autofill` | 前台手动运行 Token Logon 弹窗自动填充代理（调试用） |
| `xhsm client logs [-n 30] [--autofill]` | 查看客户端代理日志（加 `--autofill` 查看自动填充日志 `autofill.log`） |

**`xhsm client install` 常用参数**：
* `--token <密钥>`：与宿主机保持一致
* `--host <auto或固定IP>`：默认 `auto`；若跨网段无法广播，直接填宿主机 IP（如 `--host 192.168.1.100`）
* `--port <端口>`：仅在 `--host` 为固定 IP 时生效（默认 `19876`）
* `--discovery-port <端口>`：与宿主机一致（默认 `19877`）
* `--log-level <0|1|2>`：`0` 关、`1` 错误与发现事件（默认）、`2` 详细调用日志

---

### 3.3 通用工具命令

| 命令 | 说明 |
| :--- | :--- |
| `xhsm discover [--token ...]` | 扫描当前子网所有在线的 xhsm 宿主机及其 IP、端口与延迟 |
| `xhsm version` | 查看 CLI 版本及内嵌 x64/x86 代理 DLL 的 SHA256 指纹 |

---

## 4. 使用 `xnc` 批量部署多台虚拟机示例

只需把 `xhsm.exe` 传到各 VM 并执行一条命令：

```powershell
$nodes = @('VM-01', 'VM-02')
$token = 'my-subnet-secret'

foreach ($n in $nodes) {
    xnc exec $n 'cmd /c mkdir "C:\Program Files\xhsm" 2>nul'
    xnc upload $n .\dist\xhsm.exe 'C:\Program Files\xhsm\xhsm.exe'
    xnc exec $n --shell powershell "& 'C:\Program Files\xhsm\xhsm.exe' client install --token $token"
}
```

---

## 5. 运维与安全机制

### 5.1 FIPS PIN 防锁卡熔断保护
宿主机实时监测经过代理的 ISO 7816-4 `VERIFY PIN`（`INS=0x20`）返回状态字：
* 当检测到 PIN 错误且剩余重试次数 `<= --min-pin-retries`（默认 `2`，即 `63 C2` / `63 C1`）时，宿主机立刻熔断阻断后续所有 `VERIFY PIN` 请求，防止错误脚本将 eToken 5110+ FIPS 永久锁死。
* **处置流程**：
  1. 在宿主机执行 `xhsm host logs -n 50`，找到 `WARNING: VERIFY PIN failed` 对应的 `[<VM名> pid=<PID>]`；
  2. 修正该 VM 的 PIN 配置；
  3. 在宿主机执行 `xhsm host restart` 解除熔断。

### 5.2 Windows Update 覆盖自检与修复
若某台 VM 执行 Windows 更新后突然无法识别 Token，运行：
```powershell
xhsm client status
```
如果看到 `MISMATCH / OVERWRITTEN`，重新运行一次 `xhsm client install` 即可秒级修复（原版备份 `WinSCard_orig.dll` 不会丢失）。

### 5.3 常见故障速查

| 现象 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| `xhsm discover` 找不到宿主机 | 宿主机防火墙拦截 UDP 19877、跨网段隔离广播、或两端 `--token` 不一致 | 确认宿主机 `xhsm host status` 为 `Running` 且端口放行；核对 `--token`；跨网段时客户端改用 `xhsm client install --host <宿主机IP>` |
| 宿主机日志报 `0x8010001d` | 宿主机未用 Session 0 服务运行（而在 RDP 窗口里手启了 `host run`），或 `SCardSvr` 停止 | 使用 `xhsm host install` 安装为 Session 0 服务并检查 `SCardSvr` 状态 |
| `xhsm client test` 成功，但 `Cert:\CurrentUser\My` 为空 | `CertPropSvc` 尚未完成同步或刚刚替换 DLL | 执行 `Restart-Service CertPropSvc, SACSrv`，等待 3 秒后重试 |
| 某台 VM 异常蓝屏后其他 VM 短暂卡顿 | 等待 TCP Keepalive 探测断连并自动清理孤儿事务锁（约 5～15 秒） | 等待数秒自动恢复；如需立即强制解锁，宿主机执行 `xhsm host restart` |

---

## 6. 从源码重新编译

```powershell
.\scripts\build.ps1
```
编译脚本会自动先用 Visual Studio 2022 编译 x64/x86 代理 DLL，再通过 Go `go:embed` 打包生成唯一的 `dist\xhsm.exe`。
