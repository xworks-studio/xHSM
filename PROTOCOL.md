# xhsm 精简二进制协议规范

## 1. 传输模型与同子网自动发现

### 1.1 UDP 同子网自动发现（默认端口 `19877`）

当 VM 配置 `host=auto`（默认）时，首次连接或缓存地址失效时通过 UDP 广播自动探测宿主机：

- **探测请求（VM → 网卡定向广播 + `255.255.255.255` + `127.0.0.1`，共 14 字节）**：
  - `[0..3]`：Magic `"SCD?"`
  - `[4]`：Version (`1`)
  - `[5]`：Flags (`0`)
  - `[6..13]`：`FNV-1a 64-bit(token)`（Little-Endian，不广播明文密钥，且用于区分不同 Broker）
- **响应包（宿主机单播回源地址）**：
  - `[0..3]`：Magic `"SCD!"`
  - `[4]`：Version (`1`)
  - `[5]`：Flags (`0`)
  - `[6..7]`：`tcpPort` (`u16` LE，Broker 实际监听的 TCP 端口)
  - `[8..9]`：`hostNameLen` (`u16` LE) + 宿主机名 UTF-8
- VM 直接从 `recvfrom` 的源地址提取宿主机在该子网下的精确可达 IP 并缓存；后续如 TCP 建连失败则自动作废缓存重新广播发现。

### 1.2 TCP 会话模型

同子网下采用纯 TCP + 预共享 Token 鉴权（小端序 Little-Endian），无异步多路复用复杂状态机，通过连接分工彻底避免阻塞死锁：

- **Context 锚定连接**：`SCardEstablishContext` 建立长连接，持有 `remoteCtxId` 生命周期；承载轻量控制调用（`ListReaders`、`ReadCache`、`WriteCache`、`IsValidContext`、`ReleaseContext` 等）。连接断开时宿主机自动级联清理该 Context 下所有卡句柄与事务锁。
- **Card 专用连接**：每次 `SCardConnect` 为该 `hCard` 建立专用长连接并绑定到 `remoteCtxId`；承载 `Reconnect`、`Disconnect`、`BeginTransaction`、`EndTransaction`、`Transmit`、`Control`、`Status`、`State`、`GetAttrib`、`SetAttrib`、`GetTransmitCount`。
- **阻塞/取消独立连接**：
  - `SCardGetStatusChange`：每次调用使用独立短连接绑定 `remoteCtxId`，不阻塞 Context 锚定连接。
  - `SCardCancel`：使用独立短连接发送 `OP_CANCEL(remoteCtxId)`，宿主机立即调用真实 `SCardCancel` 唤醒阻塞中的 `SCardGetStatusChange`。

## 2. 帧格式

所有请求和响应均采用定长 8 字节帧头 + 变长载荷：

```text
+---------------+---------------+-----------------------+
| Magic (u16)   | OpCode (u16)  | PayloadLen (u32)      |
| 0x5343 ("CS") |               | 最大 4MB              |
+---------------+---------------+-----------------------+
| Payload (PayloadLen bytes)                            |
+-------------------------------------------------------+
```

### 基础数据类型编码

- `u8` / `u16` / `u32` / `i32`：Little-Endian 整数。
- `bytes`：`u32 len` + `len` 字节原始数据。
- `opt_bytes`：`u8 present`（0=NULL, 1=非NULL）；若 `present==1` 后接 `bytes`。
- `string`：UTF-8 编码，`u32 byteLen` + `byteLen` 字节（不含结尾 `\0`）。
- `opt_string_list`：`u8 present`（0=NULL, 1=非NULL）；若 `present==1` 后接 `u32 count` + `count` 个 `string`。

## 3. OpCode 清单

每条 TCP 连接建立后的第一个包必须是 `OP_AUTH`。

| OpCode | 名称 | 请求载荷 | 响应载荷 |
| :--- | :--- | :--- | :--- |
| `0x0001` | `OP_AUTH` | `string token`, `string vmName`, `u32 pid` | `i32 rc` |
| `0x0002` | `OP_ESTABLISH_CONTEXT` | `u32 scope` | `i32 rc`, `u32 remoteCtxId` |
| `0x0003` | `OP_RELEASE_CONTEXT` | `u32 remoteCtxId` | `i32 rc` |
| `0x0004` | `OP_CANCEL` | `u32 remoteCtxId` | `i32 rc` |
| `0x0005` | `OP_IS_VALID_CONTEXT` | `u32 remoteCtxId` | `i32 rc` |
| `0x0006` | `OP_LIST_READERS` | `u32 remoteCtxId`, `opt_string_list groups` | `i32 rc`, `opt_string_list readers` |
| `0x0007` | `OP_LIST_READER_GROUPS` | `u32 remoteCtxId` | `i32 rc`, `opt_string_list groups` |
| `0x0008` | `OP_GET_STATUS_CHANGE` | `u32 remoteCtxId`, `u32 timeout`, `u32 count`, `[string reader, u32 curState, bytes atr]...` | `i32 rc`, `u32 count`, `[u32 eventState, bytes atr]...` |
| `0x0009` | `OP_CONNECT` | `u32 remoteCtxId`, `string reader`, `u32 shareMode`, `u32 prefProto` | `i32 rc`, `u32 remoteCardId`, `u32 activeProto` |
| `0x000A` | `OP_RECONNECT` | `u32 remoteCardId`, `u32 shareMode`, `u32 prefProto`, `u32 init` | `i32 rc`, `u32 activeProto` |
| `0x000B` | `OP_DISCONNECT` | `u32 remoteCardId`, `u32 disposition` | `i32 rc` |
| `0x000C` | `OP_BEGIN_TRANSACTION` | `u32 remoteCardId` | `i32 rc` |
| `0x000D` | `OP_END_TRANSACTION` | `u32 remoteCardId`, `u32 disposition` | `i32 rc` |
| `0x000E` | `OP_TRANSMIT` | `u32 remoteCardId`, `u32 sendPciProto`, `bytes sendPciExtra`, `bytes sendBuf`, `u8 hasRecvPci`, `u32 maxRecvLen` | `i32 rc`, `u32 recvPciProto`, `bytes recvPciExtra`, `bytes recvBuf` |
| `0x000F` | `OP_CONTROL` | `u32 remoteCardId`, `u32 controlCode`, `bytes inBuf`, `u32 maxOutLen` | `i32 rc`, `bytes outBuf` |
| `0x0010` | `OP_STATUS` | `u32 remoteCardId` | `i32 rc`, `opt_string_list readerNames`, `u32 state`, `u32 proto`, `bytes atr` |
| `0x0011` | `OP_STATE` | `u32 remoteCardId` | `i32 rc`, `u32 state`, `u32 proto`, `bytes atr` |
| `0x0012` | `OP_GET_ATTRIB` | `u32 remoteCardId`, `u32 attrId` | `i32 rc`, `bytes attr` |
| `0x0013` | `OP_SET_ATTRIB` | `u32 remoteCardId`, `u32 attrId`, `bytes attr` | `i32 rc` |
| `0x0014` | `OP_GET_TRANSMIT_COUNT` | `u32 remoteCardId` | `i32 rc`, `u32 count` |
| `0x0015` | `OP_READ_CACHE` | `u32 remoteCtxId`, `bytes cardId16`, `u32 freshness`, `string lookupName` | `i32 rc`, `bytes data` |
| `0x0016` | `OP_WRITE_CACHE` | `u32 remoteCtxId`, `bytes cardId16`, `u32 freshness`, `string lookupName`, `bytes data` | `i32 rc` |
| `0x0017` | `OP_GET_DEVICE_TYPE_ID` | `u32 remoteCtxId`, `string reader` | `i32 rc`, `u32 devTypeId` |
| `0x0018` | `OP_GET_READER_DEVICE_INSTANCE_ID` | `u32 remoteCtxId`, `string reader` | `i32 rc`, `string instanceId` |
| `0x0019` | `OP_GET_READER_ICON` | `u32 remoteCtxId`, `string reader` | `i32 rc`, `bytes icon` |
| `0x001A` | `OP_LIST_READERS_WITH_DEVICE_INSTANCE_ID` | `u32 remoteCtxId`, `string instanceId` | `i32 rc`, `opt_string_list readers` |
| `0x001B` | `OP_GET_PIN` | *(空)* | `i32 rc`, `string pin`（仅当宿主机启用 PIN 下发且未触发 FIPS 熔断时返回） |
