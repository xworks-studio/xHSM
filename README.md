# xhsm

将宿主机上的物理 **SafeNet eToken 5110+ FIPS**（或其他 PC/SC 智能卡）分发给同子网多台 Windows 虚拟机，**无需打开 RDP 窗口**即可在各虚拟机的 SAC、Windows 证书库及 `SignTool` 中透明使用。

打包为**单一可执行文件 `dist\xhsm.exe`**（内嵌 x64/x86 代理 DLL，支持宿主机 DPAPI 加密下发 PIN 与客户端 `Token Logon` 弹窗自动填充），宿主机与客户端均只需这 1 个文件。

> 完整操作、参数说明与故障排查请查看 **[USER_MANUAL.md](USER_MANUAL.md)**。

## 快速安装与使用

### 方式一：通过 npm 全局安装（推荐）

```powershell
# 二选一，安装后全局命令均为 xhsm
npm install -g @xworks/xhsm
# 或使用无作用域包
npm install -g xhsm-cli

# 1. 宿主机（插物理 eToken，管理员运行）
xhsm host install

# 2. 每台客户端 / 虚拟机（管理员运行，自动发现宿主机，无需填 IP）
xhsm client install

# 3. 诊断与状态查看
xhsm discover
xhsm client status
xhsm client test --certutil
```

### 方式二：直接使用单文件 `dist\xhsm.exe`

```powershell
.\xhsm.exe host install
.\xhsm.exe client install
```

## 目录结构

```text
xhsm/
├── USER_MANUAL.md        # 完整用户操作与运维手册
├── PROTOCOL.md           # 二进制协议与 UDP 自动发现规范
├── proxy-dll/            # C++ WinSCard 代理 DLL 源码 (80 完整导出 + 3 DATA 符号)
├── cli/                  # Go 单一 CLI 源码 (零 CGO，go:embed 内嵌 x64/x86 DLL)
├── scripts/
│   └── build.ps1         # 一键编译脚本
└── dist/
    └── xhsm.exe          # 编译输出：唯一最终交付文件
```

## 重新构建

```powershell
.\scripts\build.ps1
```
