# libnpf 开发者指南

文档版本：2.39。更新日期：2026-12-06。2.3 去掉了类型化事件（`npf_callbacks.notify`、`npf_event`、`NPF_EV_*`）：事件只有 `event`（名称与 JSON）和 `session` 两个回调，第 10 节；示例相应改写。2.4 把命令行的文字移出库：库自己的命令只剩 `set` 和 `netcheck`，`status`、`show` 等的文字由程序的模块给出（第 9、12 节）。2.5：WS 中转上的媒体流也是 AnLiu 流（数据通道 0.43），`NPF_MEDIA_WS_FRAME_MAX` 去掉。2.6：库填写的结构体（`*_info`、`npf_media_stats`、列表元素）不再带 `size`，也没有 `_init`，由查询的宏传调用方的 `sizeof`（第 2 节）；`npf_media_open` 与其他创建函数一样返回错误码、经输出参数给出编号；`npf_peer_remove_id` 改名 `npf_peer_remove`；`npf_media_opt_default` 改名 `npf_media_opt_init`，保留未用的 `rcv_deadline_ms` 去掉；`no_log_ring` 改为开关 `NPF_OPT_NO_LOG_RING`；`NPF_PLATFORM` 为 4；模块的 `status_json` 钩子不再有 `first` 参数（第 12 节）。2.7：模块的配置键是 `npf_key` 表（`check` 钩子去掉），模块只包含 `npf/module.h`（`npf_int.h` 去掉），应答回调拿 `npf_env`（第 12 节）。2.8：`npf_pairing` 带角色 `admin`，分享码与远程管理（第 5 节，security.md 8.6）。2.9：账户之间的分享去掉，平台的授权只给设备所有者（security.md 0.41）。2.10：安全审计的修正（security.md 0.42 起）：配对的猜测次数、所有者的授权、`state.json` 的读入、远程管理的日志、未证明的直连路径。2.11：数据通道 `npf_channel_*`（第 11 节）：会话里可靠的字节流，与媒体流一样是一条 AnLiu 流。2.12：分享码的资源范围与只限当次会话（`npf_share_opt`）、`npf_pairing` 的 `scoped`、`npf_session_info` 的 `temp`、资源类型 `NPF_RES_APP` 与字段 `access`、`proto`、`up`、`caps`，范围的功能（`can`），分享码与配对的名字 `label`（`npf_pairing_label_set`，只用于显示），服务请求（`npf_service_open` / `_answer`，按资源名请求，主通道就是服务，通道与媒体流的 `opt.service`，第 5、11 节，security.md 8.6"资源范围"）。2.13：成员的有效期（`npf_share_opt.member_ttl_s`、`npf_pairing.until`）与改成员的范围、有效期（`npf_pairing_scope_set`、`npf_pairing_until_set`）；`app` 资源的 `proto` 是列表，`npf_service_open` 带主叫挑的协议版本，`service_request` 带 `proto`（数据通道 7.2、14）。2.14：服务请求的撤回与超时（`service_cancel` 回调，主叫 `npf_service_cancel` 撤回）；资源的 `name` 只用英文标识，新增显示名 `title`（`npf_resource.title`），每个资源至多 4096 字节、列表至多 32768 字节；`service_request` 的参数 `app` 改名 `svc`（服务类型，不是应用名）。2.15：资源的实现（第 6、12 节）：`NPF_RES_APP`，`npf_resource` 的 `title`、`access`（`NPF_ACCESS_*`）、`proto`、`up`、`caps`，`npf_resource_info` 的同名字段（`svc` 加长到 64 字节）；超过 32768 字节的列表 `NPF_ETOOBIG`；内部接口 `npf_res_access`：谁能用哪个资源只在这里决定。2.16：服务的实现（第 11 节）：`npf_service_open` 经输出参数给出服务号，`npf_slot`，返回码 `NPF_EFORBIDDEN`、`NPF_EREFUSED`、`NPF_ETIMEOUT`、`NPF_EVERSION`；`channel_open`、`media_open` 回调带服务号，`npf_channel_opt` / `npf_media_opt` 的 `service` 必填、`tag` 为 1..59；协议版本不对是 `NPF_EVERSION`（数据通道 0.70）。2.17：资源范围的实现（security.md 8.6）：`npf_share_new` 与 `npf_pairing_scope_set` 加 `err` / `errcap`（`NPF_EINVAL` 的原因，例如哪个资源不在、哪个功能不是它的）；`npf_session_info.label`（只限当次会话的码的名字）；事件 `resources` 加 `temp`；`npf_res_access` 按成员的范围与功能回答，范围变小时结束它的会话。2.18：`npf_service_answer` 的 `accept` 为 -1 时回 `unsupported`（宿主程序里其实没有应用在接）；`npf_session_info.role`（对方在这里的角色）。2.19：`npf_session_info.key`（对方的公钥：经配对来的会话与 `npf_pairing.key` 对得上，程序据此知道哪个成员在线、在用什么）。2.20：所有者只来自登录的设备（第 12 节"所有者是登录的账户"）：`NPF_EACCOUNT`、对端的 `NPF_CONFIGURED`、事件 `user_data`、`npf_request` 对 `account_logout` 与登录请求的处理、状态的 `owner`、`locked`、`owner_login`、`unpaired`。2.21：人连接设备，终端要验证（security.md 0.59）：名单按账户、按行号（`npf_pairing.row` / `account` / `login`，`npf_pairing_*` 用行号），`npf_session_info.account` / `row` 与 `NPF_SESSION_OWNER`，`npf_setup.machine_peers`，`npf_terminal_verify`、`NPF_NEED_VERIFY`、状态的 `verified`；去掉模块的 `npf_leave`。2.22：主设备批准新终端（device-account.md 0）：`npf_terminal_code`、`npf_terminal_approve`、`npf_recovery_ack`，`NPF_NEED_APPROVAL`，状态的 `approved`、`primary`、`has_primary`、`recovery_code`、`approval`（去掉 `npf_terminal_verify`、`NPF_NEED_VERIFY`、`verified`）；`npf_request` 的写请求带操作号、退出登录先存下待结清的退出。2.23：状态的 `approval_wait`（确认通道失败后还要等的秒数，第 12 节）。2.24：`npf_recovery_ack(n, id)` 带要确认的那个恢复码的标识（状态与应答的 `recovery_id`），另一个码正在显示时 `NPF_ESTATE`、不清除；状态 `recovery_new` 的 `id`（这一次换码的标识，第 12 节）。2.25：启动后、平台的会话来之前，状态按本机存着的显示（第 12 节）：`account` 是 `account.cert` 的账户，`approved`、`primary`、`has_primary` 按 `terminal.json`，新字段 `account_session` 说是不是会话的话；主设备的 `npf_terminal_code` 是 `NPF_EFORBIDDEN`。2.26：`npf_resource_grants_narrow`（把只按名称给出的授权收紧为指定功能，第 5 节）；转发的 `NPF_AUTO` 标志与状态的 `auto`，本机 UDP 转发的 `conns` 是它的流数（第 7 节）。2.27：`npf_resource_grants_drop`（彻底忘掉一个资源名：从所有范围里去掉它，范围空了的成员留着空范围，第 5 节）。2.28：`npf_destroy` 返回结果（被拒绝时 `NPF_ESTATE`，第 8 节）；Rust 绑定留下并更新到 ABI 2，它的声明由 ctest 的 `rust_layout`、`rust_abi` 对照 `npf.h`（第 2 节 ABI）。2.29：事件 `changed`（状态变了，一轮事件循环至多一次，第 10 节）；模块的 `npf_touch`（第 12 节）。2.30：登录的 welcome 一到就采纳它的会话状态（不等第一次 NAT 探测），`npf_user_approved` 与状态、事件的 `approved` 多一种“还不知道”（账户密钥换了代、正在取继任声明，第 12 节）。2.31：`NPF_ESAVE` 按修改的性质写成一条规则（“保存结果”）；`npf_pairing_scope_set`、`npf_pairing_until_set`、`npf_pairing_label_set` 给得比原来多（名字也算）而 state.json 写不进时什么都不改（之前内存里生效）。2.32：一个返回码只有一个意思：新的 `NPF_EKEEP`（-17）是“要先写下才算数而没写成：被拒绝，什么都没变”，`NPF_ESAVE` 只剩“已生效、还没写下”（“保存结果”）；改用 `NPF_EKEEP` 的：`npf_pairing_label_set`、`npf_pairing_scope_set` 与 `npf_pairing_until_set` 给得更多的方向、`npf_resource_grants_narrow` / `_drop`、`npf_share_cb` 的 `rc`、账户操作没有发出（`npf_terminal_*`、`npf_request` 的 `account_logout`、`recovery_set`、`trust_reset`，后三者原来是 `NPF_EFAIL`）；`NPF_API_VERSION` 仍是 2（函数的参数与结构体都没变，2 还没有发布过）；terminal.json 写不进时也记下待保存，`npf_save` 与每 5 秒的重试写它，`unsaved` 也算它（之前要等下一次账户写入）。2.33：`npf_session_target`（应用让一个打进来的会话在它的资源之外再连得上本机的一个回环端口，第 5 节的表“本机与会话”）。2.34：`NPF_CONNECT_KEEP` 有连接等着时的 5 秒重试只在对方不在线、断开、没有应答时，被拒绝时照常退避，每 2 分钟至多 30 秒（第 7 节的表）。2.35：`npf_service_wait` 与回调 `service_wait`（被叫告诉主叫还没答复的服务请求在等那边的人，还剩几秒；第 11 节，数据通道 0.74）。2.36：`npf_peer_info.ends`（对端已结束的尝试次数），等待结果的一方据此认出它等的那一轮的结果（第三方评审 2026-12-02）。2.37：`npf_media_stats` 末尾加 `bw_estimate`、`bw_app_limited`（尾部追加，旧程序的较小结构体照旧）。2.38：`npf_media_stats` 末尾加 `frames_sent`、`send_wait_ms`（发送端的帧在发送队列里等了多久，累计；AnLiu 补丁 0001）。2.39（2026-12-06）：账户的信任移出库（平台的设计文档 account-slim.md 第 5 节）：登录用 `npf_account_login`、退出用 `npf_account_logout`，`npf_request` 不再认识任何请求名（第 9 节）；`npf_terminal_code`、`npf_terminal_approve`、`npf_terminal_transfer`、`npf_primary_recover`、`npf_primary_list`、`npf_primary_commit`、`npf_primary_cancel`、`npf_recovery_ack` 去掉，批准、主设备、恢复码、重置信任由程序的账户模块做，库与它之间是 `npf/module.h` 的账户接缝（`npf_account_local`、`npf_account_session`、`npf_account_session_take`、`npf_account_cred_set`，钩子 `session`、`save`；第 12 节）；库的登录状态在 `login.json`；“批准与否还不知道”这一种状态没有了；`NPF_API_VERSION` 为 3；模块上限 12；`NPF_PEERS=OFF` 的构建没有账户登录。上面 2.20 至 2.32 各条里 `npf_request` 对登录、退出与写请求的处理、`npf_terminal_*`、`npf_recovery_ack`、状态的 `primary`、`recovery_*`、`approval*` 与 terminal.json 是当时的做法。文档版本与库版本、`NPF_API_VERSION` 分别编号。

本文面向在设备固件或客户端应用中集成 libnpf 的开发者。安装包提供的公开头文件是 [npf.h](../../include/npf.h)，应用写 `#include <npf.h>` 即可。第 3–11 节介绍公开 SDK；第 12 节介绍需要参与源码构建的内部模块，两种集成方式的接口边界不同。

本文以当前公开接口及其实现为准。协议细节见 [信令协议](../protocol/signaling.md)、[数据通道协议](../protocol/data-channel.md)；设计背景见 [NAT 穿透](nat-traversal.md)、[UDP 信令](signaling-udp.md)和[安全设计](security.md)。下文文件链接均为相对路径；构建命令默认在仓库根目录执行。

## 1. 基本概念

| 概念 | 说明 |
|---|---|
| 平台 | 提供信令、中转和地址探测。信令负责发现对方、协调打洞和分配中转；会话载荷端到端加密，中转不解密载荷。libnpf 用根公钥（`root`）验证平台，用服务器列表（`serverlist`）发现服务器 |
| 实例 | 一个 `npf_t`，持有独立的身份、配置和运行状态。一个进程可以有多个实例，直连实例不需要登录平台 |
| 节点（`NPF_ROLE_NODE`） | 长期运行，有编号（9 位数字）时可以被连接，同时也可以主动连接别的节点 |
| 客户端（`NPF_ROLE_CLIENT`） | 主动连接设备或进行账户操作；生命周期由应用控制。按设计从不恢复 local.json 里保存的对端：客户端是一次性的任务（一个会话、一次账户请求），它的对端就是它自己建的；保存的对端属于长期运行的节点，由节点保持连接 |
| 直连（`NPF_ROLE_DIRECT`） | 不用平台：两端用预共享密钥，经 UDP 直接连接 |
| 编号与配对口令 | 设备编号由平台分配。口令配对后双方保存公钥，后续连接可使用已保存的配对；账户授权是另一条认证路径，不一定需要口令 |
| 会话 | 两个实例之间端到端加密的连接。平台连接支持 P2P UDP、UDP 中转和 WebSocket 中转；库选择和切换路径，应用通过会话信息读取实际路径。直接地址连接不经过平台中转 |
| 资源 | 本端允许对方通过转发访问的服务、地址或反向监听范围；不控制应用数据和媒体回调的业务权限 |
| 对端 | 本实例主动连接的一方（设备编号，或直连的地址与密钥），一个 `uint32_t` 编号；可以保存，下次启动时恢复 |
| 转发 | 一个对端上的端口转发：本地（`NPF_FWD_LOCAL`，本地端口到对方的服务）、SOCKS5 代理（`NPF_FWD_SOCKS`）、反向（`NPF_FWD_REMOTE`，对方开端口连回本地），也是一个编号 |
| 应用数据 | 会话控制通道上的消息：可靠、有序，每条不超过 16384 字节 |
| 数据通道 | 会话中的可靠字节流（像 TCP），双方都可以发，可以多路同时进行、反复开关；发送方有背压，接收方可以暂停 |
| 媒体流 | 会话中的音视频帧流，可以多路同时进行、反复开关：迟到丢帧、关键帧、FEC、带宽估计 |

## 2. 构建与集成

需要 CMake 3.16 或更新版本、一个 C99 编译器（GCC、Clang，或 Windows 上的 MinGW-w64 与 MSVC：Visual Studio 2019 起，x64；单元测试只在 POSIX 系统上编译，MSVC 版由 `scripts/msvc-check.sh` 编译并跑 `tests/msvc/` 的两个程序；Windows 建议 Windows 10 2004 起：更早的版本上 `WSAPoll` 不报告被拒绝的非阻塞 `connect`，只能等连接超时）和平台线程库。默认使用 `third_party/` 中的 AnLiu、Monocypher 和 mbedTLS；启用 `NPF_USE_OPENSSL` 时还需要 OpenSSL 3 的开发文件。下面以 Linux 和 `pkg-config` 为例，固定安装库目录为 `lib`：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build --parallel
cmake -E chdir build ctest --output-on-failure
cmake --install build --prefix ./install
cc -o app app.c $(PKG_CONFIG_PATH=./install/lib/pkgconfig pkg-config --cflags --libs npf) -pthread
LD_LIBRARY_PATH=./install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} ./app
```

`app.c` 是应用自己的源文件。安装后得到 `install/include/npf.h`、`install/lib/` 下的库和 `install/lib/pkgconfig/npf.pc`。`pkg-config` 解决编译与链接参数；运行时仍需让系统找到共享库，上例用 `LD_LIBRARY_PATH` 指定。CMake 消费者可以用 `find_package(PkgConfig)` 和 `pkg_check_modules(... IMPORTED_TARGET npf)`；当前安装包没有提供 `find_package(npf CONFIG)` 所需的配置文件。

| 选项 | 默认 | 说明 |
|---|---|---|
| `NPF_BUILD_LIB` | ON | 构建共享库；Linux 上另生成静态库 `libnpf.a`（需要链接器和 objcopy，`NPF_SANITIZE` 时不生成）。可执行文件链接选项带 `-static` 时关闭 |
| `NPF_BUILD_TESTS` | ON（Windows 上 OFF） | 单元测试、API 测试、模糊测试（POSIX 程序，Windows 上不构建）；Linux 上另有 `exports`：共享库的导出与 `src/api/npf.def` 一致 |
| `NPF_BUILD_EXAMPLES` | ON | `examples/device.c`、`examples/client.c`（要 `NPF_BUILD_LIB`，Windows 上不构建） |
| `NPF_PEERS` | ON | 本节点主动连接别的节点；只被连接的设备可以关掉，程序更小。关掉后也没有账户登录（2026-12-06：`npf_account_login`、`npf_account_logout` 返回 `NPF_EUNAVAIL`） |
| `NPF_PORTMAP` | ON | 路由器端口映射（PCP、NAT-PMP），给家庭路由器后面的节点用；公网服务器上的程序（如托管服务）可以关掉，关掉后配置项 `portmap` 不起作用 |
| `NPF_LOCAL_TIME` | ON | 给人看的时间（日志每行的时间）用系统的本地时区。OFF：用 UTC，时间后带 `Z`（`2026-12-07 08:03:09.003Z`），日历自己算，静态程序里不再有 C 库的 `strftime`、`localtime`、`mktime` 和时区代码（musl：约 8 KB 代码，设备程序实测小 12 KB） |
| `NPF_TOOLS_API` | OFF | 调试工具用的同步探测、绑定查询和打洞（`npf_natprobe_run` 等）；节点用的是事件驱动的版本，不需要它 |
| `NPF_WITH_TLS` | ON | `wss://`、`https://` |
| `NPF_USE_OPENSSL` | OFF | 用 OpenSSL 3 代替 mbedTLS 做 TLS 和应用层密码学（服务器上用；mbedTLS 的调用经一把进程级锁，OpenSSL 没有这把锁） |
| `NPF_SANITIZE` / `NPF_TSAN` | OFF | ASan + UBSan / ThreadSanitizer |

**产物**

- 共享库：`libnpf.so.2`（Linux）、`libnpf.dylib`（macOS）、`libnpf.dll` 与导入库（Windows / MinGW）、`npf.dll` 与 `npf.lib`（MSVC）；
- 静态库：Linux 上的 `libnpf.a` 是一个可重定位目标，除 npf.h 的函数外全部符号都是局部的，内置的 AnLiu、Monocypher、mbedTLS 不会和应用自己的同名库冲突。macOS、Windows 暂不做这一步；
- 所有目标文件都以隐藏可见性编译，导出的只有 npf.h 的 `npf_*` 函数；Windows DLL 的导出表是 `src/api/npf.def`，`npf.h` 加函数时一起加（ctest 的 `exports` 对照）；
- `npf.pc` 的 `Libs.private`：POSIX 上 `-lpthread`，Windows 上 `npf_common` 链接的系统库（`ws2_32`、`iphlpapi`、`bcrypt`、`winmm`、`advapi32`）。

**平台与交叉编译**：代码包含 POSIX 与 Windows 平台适配；Windows 构建以 Windows 10 为最低目标。交叉编译通过 CMake 工具链文件选择目标系统和架构。当前构建脚本只在 Linux 上生成供安装的 `libnpf.a`；iOS 等需要静态库的平台还需补充打包步骤，不能直接套用 Linux 安装产物。移动端应用应自行选择可写的 `data_dir`，并按目标平台验证构建和运行行为。

**ABI**

- `NPF_API_VERSION` 为 3，soname 为 `libnpf.so.3`，两者是同一个数（CMake 配置时对照 `npf.h`，不一致就不构建）；不兼容的修改（函数的参数变了、结构体的字段挪了位置）两个一起提高。2026-11-28 由 1 提到 2：名单按行号以后（2.21）`npf_pairing` 的字段换了位置、`npf_pairing_*` 的参数由公钥改成行号，却一直还叫 `libnpf.so.1`；2026-12-06 由 2 提到 3：`npf_terminal_*`、`npf_primary_*`、`npf_recovery_ack` 去掉，登录改经 `npf_account_login`（账户的信任是模块的，第 12 节）；
- 接口就是 C 的 `npf.h`。Rust 绑定（`bindings/rust`：`npf-sys` 是手写的声明，`npf` 是安全接口）留着，2026-12-06 更新到 ABI 3（去掉的函数随之去掉），2026-11-28 更新到 ABI 2（此前它的声明停在 2.21 以前：`npf_pairing` 的布局、`npf_pairing_*` 的参数都对不上）。手写的声明靠两项检查跟住 `npf.h`，改 `npf.h` 的提交里一起改 `npf-sys`，发布前两项都要通过（`bindings/rust/check.sh layout`、`check.sh abi`，ctest 名 `rust_layout`、`rust_abi`；都不链接 libnpf、不用网络；本机没有 cargo、cargo 的本地缓存里没有所需的 crate、或（`abi`）没有 libclang 时跳过，不算失败）：
  - `rust_layout`：`npf-sys` 每个结构体的大小和每个字段的偏移，与 C 编译器对 `npf.h` 算出的逐项相同（`npf-sys/csrc/layout.c` 与 `tests/layout.rs` 两张同序的表；Rust 一侧漏写字段编译不过）；
  - `rust_abi`（`bindings/rust/abi-check`）：用 bindgen 从 `npf.h` 生成声明，与手写的逐项对照：每个函数的参数个数、各参数与返回值的类型，每个结构体的字段名、顺序与类型，回调类型，常量的值；两边互查，`npf.h` 有而 `npf-sys` 没有、`npf-sys` 有而 `npf.h` 没有都算不一致。同时核对 `csrc/layout.c` 列全了 `npf.h` 的每个结构体和字段、`src/api/npf.def` 列全了每个函数；
- 结构体只在末尾增加字段，库按双方构建都知道的部分读写；
- 应用交给库的结构体（`npf_options`、`npf_callbacks`、`npf_setup`、`npf_peer_opt`、`npf_forward_opt`、`npf_resource`、`npf_media_opt`、`npf_channel_opt`）以 `size` 开头，用各自的 `*_init` 宏初始化：宏把调用方的 `sizeof` 传给库（`npf_options_init_size` 等），库写入默认值，只写这么多字节；读取时缺少的尾部字段用默认值；
- 库填写的结构体（`npf_peer_info`、`npf_forward_info`、`npf_node_info`、`npf_session_info`、`npf_media_stats`、列表元素 `npf_resource_info`、`npf_pairing`）没有 `size`，不用初始化：查询的宏（`npf_peer_get`、`npf_resource_list` 等）把调用方的 `sizeof` 传给库（`npf_peer_get_size` 等），库只写这么多字节，多出的尾部清零。列表按调用方的元素大小定位每个元素，旧程序较小的元素也一样；
- `npf_endpoint`、`npf_frame_info` 等小结构不扩展；
- 事件是名称加 JSON：新版本可能增加事件和 JSON 键，应用忽略不认识的即可。

大小字段只解决结构体扩展，不保证新函数在旧库中存在。部署时仍应检查所需符号和行为；旧版头文件的兼容性应通过独立消费者验证。

## 3. 快速上手

### 3.1 设备：被别人连接

完整程序见 [device.c](../../examples/device.c)。下面是应用初始化函数中的片段，需要包含 `<npf.h>` 和 `<stdio.h>`。`roots`、`list`、`list_len` 和 `cred` 由应用提供；`roots` 必须是真实平台根公钥，不能使用全零占位值。`on_event`、`on_session`、`on_data` 由应用实现。

```c
npf_setup su;
npf_callbacks cb;
npf_options o;
npf_t *dev = NULL;
char err[256];
int rc;

npf_setup_init(&su);
su.roots = (const uint8_t (*)[32])roots;
su.nroots = 1;
su.serverlist = list;               /* 签名的服务器列表（字节），固件里自带 */
su.serverlist_len = list_len;
su.model_cred = cred;               /* 型号凭证，从加密存储读出，不落盘 */
su.serial = "SN0001";

npf_callbacks_init(&cb);
cb.event = on_event;                /* 事件：名称与 JSON（第 10 节） */
cb.session = on_session;            /* 会话建立、结束 */
cb.data = on_data;                  /* 对方发来的应用数据 */

npf_options_init(&o);
o.setup = &su;
o.data_dir = "./device-data";        /* 每个实例使用独立的持久化目录 */
o.role = NPF_ROLE_NODE;
o.cb = &cb;
o.app_name = "acme-nas";            /* 1-32 个 a-z 0-9 . _ -，平台的记录里看得到 */
o.app_ver = "2.3.0";
if (npf_create(&o, &dev, err, sizeof err) != NPF_OK) {
    fprintf(stderr, "npf_create: %s\n", err);
    return 1;
}

npf_resource web;                   /* 连上的人能访问什么（第 6 节） */
npf_resource_init(&web);
web.type = NPF_RES_TCP;
web.svc = "http";
web.name = "nas";
web.service.host = "127.0.0.1";
web.service.port = 5000;
web.flags = NPF_PERSIST;            /* 记进 local.json，下次启动还在 */
rc = npf_resource_put(dev, &web, err, sizeof err);
if (rc == NPF_ESAVE) {
    fprintf(stderr, "资源已生效，但保存失败；稍后用 npf_save 重试\n");
} else if (rc != NPF_OK) {
    fprintf(stderr, "npf_resource_put: %s\n", err);
    npf_destroy(dev);
    return 1;
}
if (npf_start(dev) != NPF_OK) {
    npf_destroy(dev);
    return 1;
}
/* ... 运行中 ... */
npf_destroy(dev);                   /* 停止、等待、释放 */
```

第一次运行时库用型号凭证向平台注册，拿到编号和每台不同的默认配对口令（第 5 节）。用户在手机或电脑上输入编号和口令即可连接。

### 3.2 客户端：连接一台设备

完整程序见 [client.c](../../examples/client.c)。客户端仍需要平台根公钥和服务器列表，但不需要设备凭证。以下片段中的 `roots`、`list`、`list_len`、`device_number`、`pairing_password` 和 `my_device` 由应用提供；设备编号应来自实际注册结果，且包含有效校验位。

```c
npf_setup su;
npf_callbacks cb;
npf_options o;
npf_t *cli = NULL;
uint32_t peer = 0, fwd = 0;
char err[256];
int rc;

npf_setup_init(&su);
su.roots = (const uint8_t (*)[32])roots;
su.nroots = 1;
su.serverlist = list;
su.serverlist_len = list_len;
npf_callbacks_init(&cb);
cb.event = on_event;
cb.session = on_session;
npf_options_init(&o);
o.setup = &su;
o.data_dir = "./client-data";
o.role = NPF_ROLE_CLIENT;
o.cb = &cb;
if (npf_create(&o, &cli, err, sizeof err) != NPF_OK) {
    fprintf(stderr, "npf_create: %s\n", err);
    return 1;
}

npf_peer_opt po;
npf_peer_opt_init(&po);
po.target = NPF_TARGET_NUMBER;
po.number = device_number;
po.password = pairing_password;    /* 首次配对的口令；已有配对时可为 NULL */
po.ctx = &my_device;                /* 应用自己的上下文，npf_peer_get 读出 */
rc = npf_peer_create(cli, &po, &peer, err, sizeof err);
if (rc != NPF_OK && rc != NPF_ESAVE) {
    fprintf(stderr, "npf_peer_create: %s\n", err);
    npf_destroy(cli);
    return 1;
}

npf_forward_opt fo;
npf_forward_opt_init(&fo);
fo.kind = NPF_FWD_LOCAL;
fo.listen.port = 0;                 /* 0：系统分配，事件 forward 之后用 npf_forward_get 查 */
fo.target.host = "127.0.0.1";
fo.target.port = 5000;
rc = npf_forward_create(cli, peer, &fo, &fwd, err, sizeof err);
if (rc != NPF_OK && rc != NPF_ESAVE) {
    fprintf(stderr, "npf_forward_create: %s\n", err);
    npf_destroy(cli);
    return 1;
}
if (npf_start(cli) != NPF_OK) {
    npf_destroy(cli);
    return 1;
}
/* ... 等待事件并执行业务；完成后： */
npf_destroy(cli);
```

- `session` 回调（`up = 1`）带会话编号，`npf_session_get` 查它属于哪个对端；事件 `forward`（`"up": true`）之后浏览器打开 `http://127.0.0.1:端口` 就是设备上的页面；
- `npf_session_send(cli, session, buf, len)` 发送应用数据，对方的 `data` 回调收到；`npf_channel_open` / `npf_channel_send` 在数据通道上传字节流，`npf_media_open` / `npf_media_send` 发送音视频（第 11 节）；
- 第一次连接用口令配对，之后库在 `data_dir/local.json` 里记住对方的公钥。设备被重置、换了密钥时，对端进入 `NPF_PEER_ENDED`，`needs` 带 `NPF_NEED_PAIRING_LOST`，要用 `npf_peer_setopt` 的 `NPF_PEER_OPT_PASSWORD` 给它现在的口令。

### 3.3 不经平台的直连

两端在同一网络或有固定地址时，可以完全不用平台。两端各有一份同样的 32 字节随机密钥，然后：

- 被连接的一方：`NPF_ROLE_DIRECT`，`npf_setup` 里给 `direct_port`（和可选的 `direct_host`）与 `direct_psk`；
- 连接的一方：`NPF_ROLE_DIRECT`，`npf_peer_create` 的 `target = NPF_TARGET_DIRECT`，给 `host`、`port` 和 `psk`。

`direct_port = 0` 表示不启动直连监听器，与转发的“端口 0 自动分配”不同；`direct_host = NULL` 默认监听所有地址，需要仅本机访问时显式设为 `"127.0.0.1"`。握手为 Noise_NNpsk0，传输使用 AnLiu，转发、应用数据和媒体流都可以用。

## 4. 启动、目录与配置

**两种启动方式**，二选一：

- **`npf_setup`**（推荐）：应用把启动参数用字段给出，`conf_dir`、`conf_file` 为 NULL，`data_dir` 必填；
- **配置文件**：`conf_dir` 里的 `npf.conf`（或 `conf_file`），每行 `key = value`。

`npf_setup` 的字段会转换为内部配置键，再进入相同的初始化流程；`npf_config_get` 仍按键查询。秘密键 `password`、`cred`、`model_cred`、`direct_psk` 返回 `(hidden)`。两种入口的区别主要在参数来源、默认值和文件路径处理。

所有路径（目录、`conf_file`、服务器列表、`psk_file` 等）都是 UTF-8，Windows 上也一样：库在 Windows 上把它们转成 UTF-16 再调用宽字符的文件 API，不经过 ANSI 代码页。所以宿主程序不需要 UTF-8 代码页清单（npf 程序自己有这个清单，它的命令行参数和环境变量本来就是 UTF-8）。

没有对应字段的配置键，例如其他 `hosted_*` 键、`sig_idle_s`、`resource` 行和模块配置，可以写入 `npf_options.overrides`，格式为多行 `key = value`。使用 `npf_setup` 时，`overrides` 不能再包含下表对应的键，即使对应字段保持默认值也不行；冲突返回 `NPF_EINVAL`。`serial_file`、`direct_psk_file`、`model_cred_file` 也不能通过该方式传入，应使用 `serial`、`direct_psk`、`model_cred` 字段。配置文件入口没有这一字段冲突限制。

| 字段 | 键 | 说明 |
|---|---|---|
| `roots`、`nroots` | `root` | 平台的根公钥（字节），1–2 个 |
| `serverlist` + `serverlist_len` / `serverlist_file` | `serverlist` | 签名的服务器列表，字节或文件，二选一；字节每次启动写到 `data_dir/serverlist-builtin.bin`。签名对而内容不合格（没有 `serial`，或没有一台带 `id`、32 字节 `dh_pub` 与 `ws` 地址的服务器）时记一行警告，不用这份列表 |
| `serverlist_saved` | `serverlist_saved` | 平台下发的新列表保存在哪里，NULL 为 `data_dir/serverlist-saved.bin`，`""` 不保存 |
| `server_url`、`server_pub` | `server`、`server_pub` | 测试用：直接给一台服务器的地址与公钥；只在配置文件里的 `server_udp`（`IP:端口`）再给它的 UDP 信令地址，没有时只经 WebSocket |
| `doh_servers` | `doh_servers` | 测试用：服务器列表的 DoH 备用渠道 |
| `cred`、`password` | `cred`、`password` | 一机一密的设备凭证 `NPFD1.…` 与默认口令 |
| `model_cred`、`serial`、`hw_info` | 同名 | 一型一密的型号凭证 `NPFV2.…`、序列号（不给时用最小的物理网卡地址）、硬件信息 |
| `model` | `model` | 产品型号，平台用于统计 |
| `direct_host`、`direct_port`、`direct_psk` | `direct`、`direct_psk` | 直连的监听地址与密钥（字节） |
| `udp_port` | `udp_port` | 主 UDP 端口，0 为任意 |
| `no_portmap` | `portmap = 0` | 不向路由器申请 PCP / NAT-PMP 端口映射 |
| `relays_only` | `connect_mode = secure` | 只走中转（默认 `p2p`，直连优先） |
| `max_calls` | `max_calls` | 同时被连接的会话上限，默认 32 |
| `punch_lead_ms`、`punch_sockets` | 同名 | 打洞参数，默认自动 |
| `no_host_report` | `report_host = 0` | 登录时不报告主机信息 |
| `no_hosted_trust` | `hosted_trust = 0` | 不接受平台的任何凭证：人的终端都连不上它，只剩机器对端与直连（security.md 9.2） |
| `machine_peers` | `machine_peers = on` | 接受按密钥的呼叫方（机器对机器：没有账户的对端，security.md 8.3）；默认不接受。只能在创建时给（npf.conf：只能写在文件里），运行中与远程都改不了 |
| `peer_idle_s` | `peer_idle` | 按需连接的对端（第 7 节）默认的空闲秒数；0 为 300 |

`npf_create` 会校验 `npf_setup`，失败时在 `err` 中说明字段或配置问题。常见原因包括：非直连角色没有 `roots`；同时给出 `serverlist` 和 `serverlist_file`；两者均未给出且没有 `server_url`；给了 `server_url` 却没有 `server_pub`；`cred` 缺少 `password`；同时给出 `cred` 和 `model_cred`；非零 `direct_port` 缺少 `direct_psk`；数值越界（按下文的键表，`err` 为 `npf_setup: udp_port: a number from 0 to 65535` 这样的一句；`punch_lead_ms` 只有 −1 表示自动）。

配置文件入口还支持 `serial_file`、`direct_psk_file`、`model_cred_file`（型号凭证在单独的文件里，取第一行；`model_cred` 优先，让 npf.conf 本身没有秘密）等键。对端由应用通过第 7 节的 API 建立；npf.conf 和 `overrides` 中的 `node =` 行会返回 `NPF_EINVAL`。

**两个目录**

| 目录 | 库的权限 | 内容 |
|---|---|---|
| `conf_dir`（配置文件方式） | 只读 | `npf.conf` 及其中引用的文件 |
| `data_dir` | 读写 | `identity`（本机密钥）、`node.json`（注册得到的编号与默认口令）、`state.json`（口令、配对、所有者）、`account.cert`、`serverlist-saved.bin`、`serverlist-builtin.bin`（`npf_setup` 以字节给出的服务器列表，每次启动写入）、`local.json` |

- 需要保留身份和配对时，`data_dir` 应位于持久化存储上；丢失后的行为取决于角色和凭证，见第 5 节。`state.json` 存在但损坏（读不出、解析不了、没有口令字符串）时不按首次运行处理：用副本 `state.json.bak`，两份都坏时 `npf_create` 照常成功但处于安全模式（拒绝呼叫与配对，状态 JSON 有 `state_damaged`），见安全设计 5.1；`node.json` 损坏时同样先用副本 `node.json.bak`，没有可用的副本时 `npf_create` 失败（"… node.json is damaged …"），不当作未登记而重新登记（那会换一个编号）；`local.json` 读不出（别的用户的文件、I/O 错误）时 `npf_create` 失败，不当作第一次运行而覆盖；POSIX 文件权限中，`identity`、`state.json`、`local.json` 等敏感文件按 0600 写入；保存的直连对端密钥也在 `local.json` 中（读入后内存里的文件文本即擦除）；
- 同一个 `data_dir` 不要同时给两个实例或两个进程用：库不提供目录独占锁，应用需要自行保证独占访问。

**生效的设置**按顺序叠加，后者覆盖前者：npf.conf（或 `npf_setup` 的字段）、`npf_options.overrides`、`local.json` 的 `settings`（带保存的 `npf_config_set` 写在这里）。库从不写 npf.conf；运行时保存的设置、对端、转发和资源都写进 `data_dir/local.json`（临时文件 + rename，原子替换）。

**键表**：库的每个配置键都在一张表里（`src/service/conf.c`，architecture.md 7.1）：类型（字符串、范围内的整数、`0` / `1` 的开关、几个值之一），默认值，以及从哪里来（只能来自 npf.conf 或 `npf_setup`、`npf_config_set` 即时生效、秘密、有对应的 `npf_setup` 字段、相对配置文件的路径、可以多行）。npf.conf、`overrides` 与 `npf_setup` 给出的值在 `npf_create` 时按表检查，不合格返回 `NPF_EINVAL`，`err` 说明哪个键、要什么（如 `npf.conf: max_calls: a number from 0 to 4096`、`overrides: connect_mode: p2p or secure`）；`local.json` 中不合格或只能来自 npf.conf 的设置记一行警告后忽略；`npf_config_set` 同样按表检查。`hosted_exec` 是 64 位的编号，按字符串保存。模块的键由模块自己检查（第 12 节）；模块读库的整数键用 `npf_conf_int`（默认值来自键表）。

**两个开关**（`npf_options.flags`），给自己管理数据的应用：

- `NPF_OPT_NO_SAVED_SETTINGS`：不应用 local.json 里的设置，带保存的 `npf_config_set` 返回 `NPF_EUNAVAIL`，`npf_command` 的 `set`（不带 `--no-save`）退出码 1；
- `NPF_OPT_NO_SAVED_OBJECTS`：不恢复、不保存对端、转发和资源；带 `NPF_PERSIST` 的创建或把 `NPF_PEER_OPT_PERSIST` 设为 1 都返回 `NPF_EUNAVAIL`。名字和备注只在本次运行有效，local.json 里原有的对象配置保留；协议需要保存的配对公钥不受此开关影响。当前按需对端要求持久化，因此不能与此开关组合使用。

## 5. 设备注册

设备拿到编号有两种方式：

| | 一型一密（`model_cred`） | 一机一密（`cred`） |
|---|---|---|
| 写进设备的 | 每个产品型号一串 `NPFV2.…`，所有设备相同 | 每台设备一串 `NPFD1.…` 和默认口令 |
| 编号 | 第一次联网时向平台注册，平台分配 | 出厂前已分配，可以印在标签上 |
| 适合 | 软件包形式分发、没有产线写入流程 | 自有硬件、有产线 |

一型一密的凭证由厂家用平台签发的厂家证书自己签发，是秘密：从加密存储读出后放进 `npf_setup`，不要写进公开的仓库或日志。

以 `NPF_ROLE_NODE` 第一次运行时库自动注册：

- 成功：事件 `enrolled`（`{"number"}`）。编号和库生成的默认口令保存在 `data_dir/node.json`，`npf_pairing_password_get` 读出口令，应用把它显示在设备界面或交给用户首次配对；
- 被拒：事件 `enroll_failed`（`{"error", "reason", "retry_in"}`：错误、下表的原因、几秒后重试），库到时自己重试；状态 JSON 的 `enroll` 记着最近一次结果。

| 原因 | 含义 |
|---|---|
| `unregistered` | 产品型号没有在平台登记 |
| `unbound` | 这份型号凭证没有在平台绑定 |
| `revoked` | 产品型号已停用，或这份凭证已吊销 |
| `expired` | 产品型号的登记已到期 |
| `whitelist` | 序列号不在白名单 |
| `quota` / `rate` | 产品型号的注册总量已满 / 本小时注册数已满 |
| `conflict` | 这个序列号属于另一台设备（硬件对不上） |
| `clone` | 同一序列号的设备正以别的密钥在线（疑似克隆） |
| `wait` | 原设备刚刚还在线，稍后自动重试 |
| `bad_chain` / `bad_sig` | 凭证不是平台认可的 / 签名不对 |
| `disabled` | 这台设备的编号已被平台停用 |

**重建设备身份**：先停止并销毁实例，再由应用决定是否清空 `data_dir`。这会同时移除保存的设置、资源、配对和账户状态；若目录里还放着应用提供的服务器列表等文件，也要安排重新提供。型号凭证设备下次启动会生成新身份并重新申请编号；是否取回原编号由平台的序列号、硬件和离线时间规则决定，见[注册协议](../protocol/signaling.md)。一机一密设备仍从同一凭证派生身份，编号、密钥和默认口令不变，但删除的配对等本地状态不会自动回来。

**配对与所有者**（设备一侧）：`npf_pairing_password_get` / `npf_pairing_password_set`（8–127 字节）读写配对口令；`npf_pairing_list` 列出名单的行（2026-11-18：一行一个**账户**，`account` 与平台给的脱敏登录名 `login`；机器对机器的行 `account` 为 0、有公钥 `key`，只在 `machine_peers` 打开时建立和使用；`row` 是行号，设备上单调递增、不重复使用，下面的函数都用它指明一行；时间与角色 `admin`：用口令配对的是管理员，用分享码配对的是成员，security.md 8.6；所有者不是行，在 `npf_status_json` 的 `owner`；成员还有 `scoped`：它不能用全部资源；`label` 是管理员写的名字，只用于显示，`npf_pairing_label_set(n, row, label)` 修改，空为去掉；`until` 是成员到期的时间（Unix 秒，0 为不到期），`npf_pairing_until_set(n, row, until)` 修改；`npf_pairing_scope_set(n, row, items, nitems, err, errcap)` 换掉成员的范围（`npf_scope_item`，同 `npf_share_opt`，0 项为全部），变小时它的会话结束；`npf_resource_grants_narrow(n, name, caps, ncaps)`（2.26）把所有**只按名称**得到资源 `name` 的授权（全部功能：成员、还没用掉的分享码、正用着临时码的会话）改成只有 `caps` 这几项功能，按名称明确给了功能的、管理员、能用全部资源的成员不变；用在资源要多出一项以前得到它的人不该顺带得到的功能之前（文件共享打开写入），先调用它，返回 `NPF_OK` 才打开；它不对照现在发布的资源（`name` 这时没发布、范围里别的资源已经撤下都不妨碍，这正是逐行 `npf_pairing_scope_set` 做不到的），没写进 `state.json` 时返回 `NPF_EKEEP` 且谁的授权都没变；`npf_resource_grants_drop(n, name)`（2.27）是**彻底忘掉**资源名 `name`：发布它的程序不会再把它当作同一样东西发布（手机 App 移除了一个文件夹），以后叫这个名称的是另一个资源，不该有人因为以前得到过旧的而得到它。它把这一项从每个成员的范围、每个还没用掉的分享码的范围、正用着临时码的会话自己的授权里去掉，不论当初是只按名称给的还是带着功能给的；范围里只有这一项的成员**留着一个空范围**（`state.json` 里 `"res": []`，重启后读回来仍是空范围）：它的行还在（`npf_pairing_list` 里 `scoped` 为 1），人还是配对着的，只是什么资源也用不了，等管理员再给；绝不变成“没有范围”，那是全部资源。范围空了的分享码直接删掉（它什么也给不出；空范围的码在 `npf_share_info` 里与“全部资源”分不出来），平台同时被告知；管理员、能用全部资源的成员与分享码不变；能用的变少的会话结束（security.md 8.6“范围变小”）。同样不对照现在发布的资源，也不删除资源本身（那是 `npf_resource_remove`）；名称不合法 `NPF_EINVAL`，没写进 `state.json` 时 `NPF_EKEEP` 且谁的授权都没变。这两个函数对调用时正在向平台申请的分享码同样处理（它的范围跟着收紧或去掉这一项；因此空了的码不生成，应用的回调得到失败）；对管理员 `npf_pairing_scope_set` 与 `npf_pairing_until_set` 返回 `NPF_EINVAL`，security.md 8.6"有效期"。只限当次会话的配对不在列表里，在 `npf_session_info` 里是 `temp`，`label` 是它的码的名字；呼入的会话，`npf_session_info.role` 是对方在这里的角色 `NPF_SESSION_OWNER` / `NPF_SESSION_ADMIN` / `NPF_SESSION_MEMBER`（按会话的账户在名单上的，不看它是凭什么接纳的；这种码的会话是成员），直连与托管的会话为 0；`npf_session_info.account` 是凭证上的账户（机器对机器、直连为 0），`npf_session_info.row` 是它的行号（与 `npf_pairing.row` 对得上；所有者、没有行的为 0），`npf_session_info.key` 是对方这台终端的公钥；握手之前与直连（没有身份密钥）为全 0），`npf_pairing_remove` 取消一个或全部；`npf_owner_reset` 忘记所有者账户：它经平台授权（`grant`）的会话立即结束，平台随即被请求忘记它，直到应答（离线时登录后再请求）。没有编号时这些函数返回 `NPF_ESTATE`；安全模式（`state.json` 与副本都不能用，`npf_status_json` 的 `state_damaged`）下也是：什么都不读、不改，设口令的说明写明安全模式（原来设口令、删除配对、忘记所有者返回 `NPF_ESAVE`，像是"已生效、没写进去"；读口令与列表照常返回）。文件修好后下一次调用就读入它。

`npf_pairing_remove(n, row)` 删除一行（那个账户的每台终端都不再被接纳，会话结束），`row` 为 0 删除全部；`npf_owner_reset` 不删除配对和角色，但删除全部分享码（这里与平台上的）。口令不能是分享码的样子（12 个分享码字符加上 `-` 或空格）；默认口令是这个样子时 `npf_create` 记一条错误（主叫会把它当分享码发，谁也不能用它配对），节点照常运行，要用 `npf_pairing_password_set` 换一个。分享码：`npf_share_new(n, &opt, cb, user, err, errcap)` 向平台要定位符（`npf_share_opt`，`npf_share_opt_init` 填默认值：`uses`、`ttl_s`，资源范围 `resources` / `nresources`（至多 32 项，每项 `npf_scope_item`：资源名与可选的功能列表 `can`，0 项为全部），只限当次会话 `temp`（1：配对不留记录，授权跟着会话），名字 `label`（给谁，用它配对的成员记下，只用于显示），成员的有效期 `member_ttl_s`（秒，0 为不到期，至多一年，不能与 `temp` 同用）；security.md 8.6"资源范围""有效期"；选项不对时 `NPF_EINVAL`，原因写进 `err`），回调在实例线程上给出完整的码（`XXXX-XXXX-XXXX`，只出现这一次：库只保存定位符和哈希，需要再显示的程序自己保存）与它的记录；`npf_share_list` 列出有效的码（定位符、剩余次数、到期时间、`temp` 与范围：`npf_share_info.resources` 是至多 32 个名字、`label` 是码的名字，`member_ttl_s` 是成员的有效期，`nresources` 为 0 即全部），`npf_share_del` 按定位符作废（本机与平台）。离线时 `npf_share_new` 返回 `NPF_ESTATE`，16 个已满 `NPF_EBUSY`；没有所有者时由平台判断（型号凭证注册的设备可以，其他回调里给 `NPF_EUNAVAIL`）。npf 程序的 `npf share` 用同样的内部接口；管理员在会话中的远程管理（`admin_*`，signaling.md"隧道内控制消息"）由库的被叫控制处理器处理，本地配置键 `remote_admin`（`on`、`members`、`off`，即时生效）限制它。本地配置键 `remote_access`（`on` 默认、`off`，即时生效）为 `off` 时拒绝一切呼入、结束呼入的会话，配对与编号都保留（security.md 8.7）；`npf_status_json` 的 `remote_access` 是它的当前值。这里修改的是设备的 `state.json`：写入失败时，收回的修改返回 `NPF_ESAVE`，已生效，`npf_node_info.unsaved` 置位；给出去的返回 `NPF_EKEEP`，没有改（“保存结果”）；`npf_save` 重写 local.json，并在 state.json 上次写入失败时也重写它（先读入本机命令行在此期间对文件的修改，不覆盖）。来电配对、锁定计数、证书等库自己的写入失败同样置 `unsaved`，由 `npf_save` 或下一次成功的写入补上。

## 6. 发布资源

资源决定 TCP/UDP 转发可以访问哪些目标，以及对方能否申请反向监听。没有发布对应资源，就不能通过这些转发访问目标；应用数据和媒体接口仍由应用自己的回调处理，不受资源列表直接控制。主叫方在会话建立时和资源更新时收到事件 `resources`（`{"session", "resources"}`，列表里是它能用的：成员的没有 `access` 为 `admin` 的）；也可以用会话所属对端的 ID 调用 `npf_resource_list(n, peer, ...)` 查询。

| 类型 | 目标 | 用途 |
|---|---|---|
| `NPF_RES_TCP` | `service`：IP 地址或 `localhost`，端口 | 一个服务。`svc` 说明它是什么：`http`、`https`（网页，`path` 为起始页）、`rdp`、`ssh` 等，供连接的一方决定怎么打开 |
| `NPF_RES_UDP` | 同上 | 允许访问一个 UDP 目标服务；反向 UDP 监听则由 `NPF_RES_REVERSE` 授权 |
| `NPF_RES_NET` | `rule`：`lan`、`*` 或 `ADDR[/PREFIX][:PORT[-PORT]]` | 允许访问一批 TCP 目标地址：`lan` 为本机与直接相连的私有网段，不同时放行 UDP |
| `NPF_RES_SOCKS` | 同 `net` | 作为代理（`NPF_FWD_SOCKS`）访问，`*` 即互联网出口 |
| `NPF_RES_REVERSE` | `rule`：`*`（1024–65535）、`PORT` 或 `PORT-PORT`，前面可加 `lan:` | 允许连接的一方在本机开端口（`NPF_FWD_REMOTE`）；默认只在回环地址上，带 `lan:` 时也可以在所有地址或本机的某个局域网地址上，只接受本机与直接相连的私有网段的连接 |
| `NPF_RES_APP` | 没有（`service`、`rule` 留空） | 本机的应用提供的一项服务（数据通道 7.2、14）：`svc` 必填，是服务类型（`rustdesk`、`camera`，或带命名空间的 `com.acme.printer`）；只用于权限，不放行任何转发目标。`proto` / `nproto` 是它会的协议版本（`svc/数字`，偏好在前，至多 4 个），`caps` / `ncaps` 是它的功能（至多 16 个），`up` 是应用现在是否在运行（`npf_resource_init` 给 1） |

- `npf_resource_put`：增加，或按名字替换；`npf_resource_remove`；`npf_resource_list(n, 0, ...)` 列出本机的；
- 带 `NPF_PERSIST` 的保存在 local.json，下次启动恢复；不带的只在这次运行有效（把保存的替换成不带的，local.json 里的那条也去掉）；
- npf.conf 或 `overrides` 里也可以写 `resource = TYPE[/SVC] TARGET NAME [显示名] [| 说明]` 行，这些是固定的（`NPF_FIXED`），不能用函数修改；
- `name` 是英文标识（小写字母、数字、`-`、`_`、`.`，至多 64 个），授权认它；给人看的是 `title`（可选，UTF-8，至多 64 字节，库照 `npf_text_display` 清理它与 `desc`），没有 `title` 时界面按 `name` 本地化（data-channel.md 7.2）；
- `access`：`NPF_ACCESS_ALL`（默认）或 `NPF_ACCESS_ADMIN`（只给管理员：成员的会话收到的列表里没有它，经它的目标、UDP 目标与 `-R` 端口也用不了，security.md 8.6）；`npf_resource_info` 里同名的字段与 `title`、`up`、`proto`、`caps` 照样给出；
- `off`：1 是暂停（2026-11-11）：资源留着、设置不变，但谁都用不了（管理员也不行，`npf_res_access` 一律 `NPF_EUNAVAIL`），不发给任何主叫、不进规则，成员正在用的会话按范围变小结束；再以 0 放一次就照原样恢复；保存的连它一起记在 local.json（JSON 的 `"off": true`，数据通道 7.2）；
- npf.conf 的写法：`resource = [admin:]TYPE[/SVC] TARGET NAME [显示名] [| 说明]`，`app` 没有 `TARGET`（`resource = app/rustdesk desktop 远程桌面`）；`proto`、`caps`、`up` 只能经函数（宿主程序代应用）给出；
- 最多 `NPF_RESOURCES_MAX`（32）个，超出时 `NPF_EBUSY`；规则不符合语法、超长、端口越界、一个资源的 JSON 超过 4096 字节，都是 `NPF_EINVAL`；整个列表的 JSON 超过 32768 字节是 `NPF_ETOOBIG`；从不截断。

查询资源和配对列表时，宏会传入数组元素大小，不需要逐个初始化元素。`count` 是实际总数；容量不足时只填前 `cap` 项并返回 `NPF_ETOOBIG`，不能用返回的总数越过数组边界。对端、转发、会话的 ID 列表也遵守这一容量规则。用 `cap = 0` 查询数量时，只要列表非空也会返回 `NPF_ETOOBIG`；之后读取列表时数量仍可能变化，需要继续处理容量不足。

## 7. 对端与转发

**对端**（`npf_peer_create`）：

| 字段 | 说明 |
|---|---|
| `target` | `NPF_TARGET_NUMBER`（`number`：设备编号）或 `NPF_TARGET_DIRECT`（`host`、`port`、32 字节 `psk`） |
| `password` | 第一次配对用的口令；配对后不再需要 |
| `connect` | `NPF_CONNECT_KEEP`（一直保持连接，断开后退避重连；有连接或 UDP 报文等着会话时（至多等 30 秒），会话因对方不在线、断开或没有应答而失败的，至少每 5 秒再试一次，对方在这期间上线就能接上；对方拒绝（不让连、忙、限额）时照常退避；这样的快速重试每 2 分钟里至多 30 秒，一点点不断的报文也不能让它一直每 5 秒打一次平台）、`NPF_CONNECT_ONCE`（一次会话，结束后进入 `NPF_PEER_ENDED`）、`NPF_CONNECT_ON_DEMAND`（有连接用到它的转发时才建立会话，空闲 `idle_ms` 后断开；只用于保存的对端，不能有反向转发） |
| `flags` | `NPF_PERSIST`：记进 local.json，下次启动恢复（`ONCE` 不能保存） |
| `name`、`nick` | 名字（`npf_peer_find` 可以按名字找）、备注 |
| `ctx` | 应用自己的上下文，`npf_peer_get` 原样读出 |

- 参数通过校验后，同一个目标再次创建返回 `NPF_EEXIST` 和已有的编号，不更新已有对象的口令、配置或上下文。编号按数值比较；直连主机名转为小写，IPv6 地址规范化后再与端口一起比较。名字被其他记录占用也返回 `NPF_EEXIST`，此时输出 ID 为 0；
- `NPF_ROLE_DIRECT` 下建编号的对端、`NPF_PEERS=OFF` 的构建里建任何对端，都是 `NPF_EUNAVAIL`；
- `npf_peer_get` 给出状态（`NPF_PEER_WAITING`、`CONNECTING`、`CONNECTED`、`RETRY`、`IDLE`、`ENDED`）和 `needs`：`NPF_NEED_PASSWORD`（没配对，要口令；口令被拒时加 `NPF_NEED_PASSWORD_WRONG`，配对丢失时加 `NPF_NEED_PAIRING_LOST`；同一个口令或分享码两次配对都发出了第 3 条消息、会话却没有建立时，不论原因，口令也被清掉、以 `not_paired` 结束：每次这样的配对都给冒充被叫的平台一次猜测，security.md 9.2）、`NPF_NEED_ACCOUNT`（经账户授权进入的，账户会话没了）。因为这些原因结束的对端，在条件满足时自己再试：给了口令（`NPF_PEER_OPT_PASSWORD`）、账户会话开始；`ends` 是已结束的尝试次数（会话结束，或者没建起来：被拒、拿不到凭证、对方不在线；按需的对端结束后照样回到 `IDLE`，只有这个数变了），要等一次结果的一方先读它，数变了以后的 `state` 与 `why` 就是它等的那一轮（当时进行中的，或下一轮）的结果；`npf_peer_connect_now` 让按需的对端现在就建立会话，让在退避等待中的马上重试，也让结束了的对端再试一次（`npf_start` 之前 `NPF_ESTATE`，`NPF_PLATFORM` 的对端 `NPF_EREADONLY`）；
- `npf_peer_remove`（会话结束，转发删除，保存的记录不再恢复）；`npf_peer_get` 的 `ctx` 是应用登记的上下文；
- 由模块打开的对端（例如为平台保存的公网映射）带 `NPF_PLATFORM`：不能删除、不能加转发、不能 `npf_peer_connect_now`（`NPF_EREADONLY`），可修改的选项见下表；平台映射的转发也带 `NPF_PLATFORM`，不能删除；
- `npf_peer_list`、`npf_peer_find`；`NPF_ROLE_NODE` 和 `NPF_ROLE_DIRECT` 启动时恢复保存的对端，`NPF_ROLE_CLIENT` 按设计不恢复（见第 1 节：保存的对端是长期运行的节点的）。恢复的对端在 `npf_start` 之前就能枚举，这时用 `NPF_PEER_OPT_CTX` 登记上下文。

**修改对端选项**：`npf_peer_setopt(n, peer, opt, val, len)` 每次修改一项。整数传变量地址，`len = sizeof(int)`；字符串传 NUL 结尾的内容，`len = 0`；上下文直接传指针本身，`len = 0`，不要传指针变量的地址。

| 选项 | 值与行为 |
|---|---|
| `NPF_PEER_OPT_CONNECT` | 传 `int`。`KEEP` 在运行中没有会话时尝试连接；`ONCE` 要求对端未保存，已有会话结束后进入 `ENDED`，没有会话时直接进入 `ENDED`；`ON_DEMAND` 要求对端已保存且没有反向转发 |
| `NPF_PEER_OPT_IDLE_MS` | 传 `int`，范围 0–86400000 毫秒；0 使用实例的 `peer_idle`（秒，默认 300）。非按需对端也可以先设置，切换为按需时使用；修改 `peer_idle` 不会自动改变连接方式 |
| `NPF_PEER_OPT_PERSIST` | 传 `int`，只接受 0 或 1。1 保存对端、直连密钥和非平台转发；0 取消下次启动恢复，保留固定公钥、名字和备注。`ONCE` 不能设为 1，按需对端不能设为 0；禁用对象保存时不能设为 1 |
| `NPF_PEER_OPT_NAME` | 名字最多 32 字节，仅含字母、数字、`.`、`_`、`-`，不能全为数字或等于 `all`，不能与其他对端或本地记录重名；空串清除名字 |
| `NPF_PEER_OPT_NICK` | 备注最多 128 字节，不含控制字符；空串清除备注。未禁用对象保存时，名字和备注即使属于临时对端也会写入 local.json |
| `NPF_PEER_OPT_CTX` | 设置或清除应用上下文；允许 NULL。库不释放该指针（第 10 节） |
| `NPF_PEER_OPT_PASSWORD` | 非空字符串，最多 127 字节；用于编号对端的后续配对，缺少口令或上次口令被拒时立即再试，不写入保存的对端配置。分享码即使对端已配对也要交给设备（成员又拿到一个邀请码、协助码）：不是它配对的会话结束，下一次会话用它配对；`npf_peer_info.code` 给出结果（`NPF_CODE_GIVEN` 进行中、`USED` 设备收下、`REFUSED` 被拒，原因在 `code_why`），被拒时对端照旧经账户凭证（或记住的公钥）连接，连不上才以这个原因结束；现在的会话就是这个码配对的时 `NPF_EEXIST`，什么都不做（比的是整个码的指纹，不只是定位符）。每给一个码 `code_gen` 加一（同一个码还在配对或会话还在时不变），`code_session` 是这个码配对的、还在的会话：调用者给码后立刻读下 `code_gen`，只认这个编号的结果与会话，同一台对端先后给了两个码时前一个的调用者不会拿到后一个的结果。直连或平台对端不接受此选项 |

`NPF_PLATFORM` 对端的 `CONNECT`、`IDLE_MS`、`PERSIST` 返回 `NPF_EREADONLY`，`PASSWORD` 返回 `NPF_EINVAL`；可以修改 `NAME`、`NICK`、`CTX`。参数长度或取值不合法时返回 `NPF_EINVAL`。需要保存的变更若写盘失败，返回 `NPF_ESAVE`，运行状态已经改变。

例如，把一个临时对端改为持续连接并保存，应先改连接方式，再开启保存；每一步分别检查结果：

```c
int mode = NPF_CONNECT_KEEP;
int rc = npf_peer_setopt(n, peer, NPF_PEER_OPT_CONNECT, &mode, sizeof mode);
if (rc != NPF_OK && rc != NPF_ESAVE)
    return rc;
int persist = 1;
return npf_peer_setopt(n, peer, NPF_PEER_OPT_PERSIST, &persist, sizeof persist);
```

**转发**（`npf_forward_create`）：

| kind | proto | listen | target |
|---|---|---|---|
| `NPF_FWD_LOCAL` | TCP、UDP | 本机地址，默认 `127.0.0.1`，所有地址写 `0.0.0.0`、`::` 或 `*`；端口 0 由系统分配 | 对端一侧的主机和端口 |
| `NPF_FWD_SOCKS` | TCP | 同上 | 无 |
| `NPF_FWD_REMOTE` | TCP、UDP | 对端上的地址：IP 地址、`localhost` 或 `*`（主机名是 `NPF_EINVAL`），默认 `127.0.0.1`；其他地址（所有地址，或对端的某个局域网地址）要对端的 reverse 资源带 `lan:`；端口 0 由对端选择，要它的 reverse 资源是 `*` 或 `lan:*` | 本机一侧的主机和端口 |

- 本机端口被占用、组合不合法这类立即可知的错误在创建时返回（`NPF_EFAIL`、`NPF_EINVAL`），不留下对象；每个对端最多 `NPF_PEER_FORWARDS_MAX`（64）条，超出 `NPF_EBUSY`；
- 目标是对端发布的网页资源（`tcp/http`）的本机转发，先看连接的第一个请求的 `Host`：不是 IP 地址、`localhost`、`*.localhost` 的回 421 并关闭（DNS 重绑定，[安全设计](security.md) 8.8）；
- `npf_forward_get`：状态（`NPF_FWD_WAITING`、`UP`、`FAILED` 与 `why_code`）、实际使用的端口、当前连接数、被对端拒绝的连接数。`NPF_FWD_FAILED` 只表示整条规则不能用（端口被占、对端拒绝反向监听），规则在会话中自己退避重试，`NPF_FWD_WHY_FORBIDDEN`（对端的策略）等下一次会话；模块类型的转发 `kind` 为 0；单条连接被对端拒绝（目标不在它发布的资源里）只计数（`refused`，最近一次的目标在 `refused_why`），同一个 SOCKS 代理上允许的目标照常连通；
- 带 `NPF_PERSIST` 的转发要求对端也是保存的；local.json 里保存的是请求的端口（0 仍是 0），实际端口只是运行状态；
- `NPF_AUTO`（`npf_forward_opt.flags`，2.26）：这条转发是程序为了做别的事自己建的（打开对方的一个资源），不是用户要的。库只记下并报告（`npf_forward_info.flags`、状态 JSON 的 `"auto": true`），让程序知道哪些可以由它自己再拿掉（例如到上限时腾位置）；不能与 `NPF_PERSIST` 同用（`NPF_EINVAL`），对端连同转发被保存后它就不再是；
- `npf_forward_info.conns`（状态 JSON 的 `conns`）：TCP 是现在开着的连接数；本机的 UDP 转发是它现在的流数（流空闲一段时间后结束，data-channel.md 15），所以“没有连接”对 UDP 也表示没在用；
- `npf_forward_remove`、`npf_forward_list(n, peer, ...)`（`peer` 为 0 列出全部）、`npf_forward_setopt`（`NPF_FWD_OPT_CTX`，同 `npf_peer_setopt` 的约定；`npf_forward_get` 的 `ctx` 读出它；`NPF_FWD_OPT_TITLE`：人起的名字，至多 `NPF_FWD_TITLE_MAX` 64 字节的纯文本，`""` 去掉，保存的转发连它一起记在 local.json，平台的转发 `NPF_EREADONLY`；创建时也可以在 `npf_forward_opt.title` 给出，`npf_forward_get` 的 `title` 读出）。

**保存结果**：`NPF_PERSIST` 表示下次启动是否自动恢复对象，不等于对象是否已经成功写盘。即使对端没有此标志，名字、备注和配对公钥也可能保存在 local.json 中；关闭 `NPF_PERSIST` 不会删除这些信息。

文件写不进时只有两种结果，一种一个返回码（2.32；设备状态的两类见 security.md 8.6“状态文件写不进”）：

- `NPF_ESAVE`：**已生效，还没写下**。local.json 里的设置与对象，state.json 里收回或替换的修改（删除配对的一行、删除分享码、忘掉所有者、改口令、成员的范围变小、期限提前），以及库的登录状态 login.json（会话开始时记下的账户与登录号、结清了的退出）和模块自己的文件里已经生效的东西（模块的 `save` 钩子，第 12 节；npf 的账户模块的 terminal.json）。`npf_save` 写下它（state.json 与 login.json 库自己也每 5 秒重试；模块的文件等 `npf_save` 或模块的下一次写），成功之前重启就丢了；
- `NPF_EKEEP`：**被拒绝，什么都没变**：要先写下才算数而没写成（或状态会超出上限）。state.json 里给出去的修改（生成分享码、成员的范围多出东西、期限推后或去掉、名字），退出登录要先记下的东西（`npf_account_logout`：login.json 写不成就没有退出；账户模块的操作同理，由模块的命令回答），以及 `npf_resource_grants_narrow`、`npf_resource_grants_drop`（性质是收回，但应用要依据它们已经存下才做下一步）。`npf_save` 没有它的内容可写，要重新调用。

所以 `rc != NPF_OK && rc != NPF_ESAVE` 的写法（示例里）对每个接口都对：`NPF_ESAVE` 就是做成了。例如“先收窄授权、再开放写入”，`npf_resource_grants_narrow` 返回 `NPF_OK` 才接着开放，`NPF_EKEEP` 时谁的授权都没变。`npf_node_get` 的 `unsaved` 表示 local.json、state.json 或 terminal.json 有待保存内容；当前对象 info 的 `saved` 也依据这份全局状态计算，因此某个对象 `saved == 0` 不一定表示只有它的保存失败。成功保存会写入全部待保存内容；成功之前重启，新建的持久对象可能丢失，已删除的可能恢复。设备配对与所有者的保存失败另见第 5 节。

库里没有对端和转发的命令语法：命令行、配置界面由应用自己实现，调用这些函数。

## 8. 线程与生命周期

`npf_create` →（建立对端、转发、资源）→ `npf_start` 或 `npf_run` →（调用）→ `npf_stop` → 运行结束（事件 `stopped`，`npf_run` 返回）→ `npf_destroy`。

- `npf_start` 在后台线程运行实例；`npf_run` 在调用线程运行，直到结束才返回。每个实例只能成功启动一次，停止后不能重新启动。`npf_stop` 只请求停止并立即返回，不表示清理已完成；
- **线程安全不等于任何状态下都能成功**：实例运行时，其他线程的同步调用会投递到实例线程并等待结果；实例线程内调用直接执行。启动前可配置对象、读取状态，但连接和网络检查等操作可能返回 `NPF_ESTATE`。运行结束后，返回错误码的实例操作通常返回 `NPF_ESTATE`，返回 JSON 指针的查询返回 NULL；
- **销毁**：从实例执行线程之外调用 `npf_destroy`，它会停止运行，等待事件循环和已进入的调用结束，再释放实例，返回 `NPF_OK`（`NULL` 也是）。应用必须先阻止其他线程发起新的调用，不能与销毁竞争使用同一指针。在该实例的回调中（以及共享运行时的线程上，见下）调用被拒绝：返回 `NPF_ESTATE`，记一行错误日志，什么都不释放，实例照常运行；要释放它的一方（例如给回调当 `user` 的上下文的主人）据此知道实例还在，换一个线程再调用，在 `NPF_OK` 之前不能释放回调还会用到的东西。Rust 绑定就是这样做的：`Npf` 在回调里被丢弃时，交给另一个线程销毁，销毁完成后才释放回调的上下文；
- **回调与内存**：运行期间的业务回调在实例线程串行执行，可以调用本实例允许在当前状态使用的 API，不要阻塞。回调参数只在本次调用期间有效；库函数返回的 JSON 和文本用 `npf_free` 释放。启动前的同步命令回调以及初始化、销毁期间的日志回调可能在调用线程执行，不能假定全部回调都来自后台线程；
- **多个实例**：默认各自使用后台线程，日志级别、最近日志和 `log` 回调独立；共享运行时可以让多个实例共用线程。任何回调都应避免同步等待另一实例，以防形成循环等待；
- **共享运行时**：实例很多时（例如服务器上为每个用户开一个），`npf_runtime_new(threads)` 建一组线程，`npf_options.runtime` 指向它，`npf_create` 时选定实例最少的线程，`npf_start` 在那里运行（这样的实例不能 `npf_run`：`NPF_ESTATE`）。回调不能阻塞：在运行时的线程上，调用另一线程上的实例返回 `NPF_ESTATE`（返回文字的函数为 NULL），`npf_destroy` 对任何实例都被拒绝（返回 `NPF_ESTATE`），都记一行错误日志，而不是等待（两个线程各自等对方就会永远等下去）；同一线程上的实例和自己照常调用；`npf_runtime_free` 在最后一个实例销毁之后调用；
- 对端、转发、会话、数据通道和媒体流都使用实例内的整数 ID，0 表示没有对象。ID 不能跨实例或跨重启使用；对象结束或删除后应丢弃其 ID。查询不存在的对象返回 `NPF_ENOENT`，查询仍需遵守实例运行状态限制。

## 9. 接口一览

| 类别 | 函数 |
|---|---|
| 初始化（宏，各有 `_init_size` 函数） | `npf_options_init`、`npf_callbacks_init`、`npf_setup_init`、`npf_peer_opt_init`、`npf_forward_opt_init`、`npf_resource_init`、`npf_media_opt_init`、`npf_channel_opt_init`；查询与列表的宏传结构体大小（`npf_peer_get` → `npf_peer_get_size` 等） |
| 生命周期 | `npf_create`、`npf_start` / `npf_run`、`npf_stop`、`npf_destroy`、`npf_free`、`npf_version`、`npf_api_version`、`npf_runtime_new` / `npf_runtime_free` |
| 对端 | `npf_peer_create`、`npf_peer_remove`、`npf_peer_find`、`npf_peer_list`、`npf_peer_get`、`npf_peer_setopt`、`npf_peer_connect_now` |
| 转发 | `npf_forward_create`、`npf_forward_remove`、`npf_forward_list`、`npf_forward_get`、`npf_forward_setopt` |
| 资源 | `npf_resource_put`、`npf_resource_remove`、`npf_resource_list` |
| 配对与所有者 | `npf_pairing_password_get` / `_set`、`npf_pairing_list`、`npf_pairing_remove`、`npf_pairing_label_set`、`npf_pairing_scope_set`、`npf_resource_grants_narrow`、`npf_resource_grants_drop`、`npf_pairing_until_set`、`npf_owner_reset`、`npf_share_new` / `_list` / `_del` |
| 本机与会话 | `npf_node_get`、`npf_node_key`、`npf_session_get`、`npf_session_list`、`npf_network_changed`、`npf_network_hint`（2026-12-08：系统说网络可能变了，例如 Android 的默认网络换了；库立即看一次，不等它自己每 2 秒的那一次，没变就什么都不做，不重开套接字）、`npf_save`；`npf_session_target(session, "127.0.0.1:PORT", on)`：应用让一个打进来的会话在它的资源之外再连得上本机的一个回环端口，或收回（2026-11-28）。给自己决定谁能用、并在服务里自己认人（凭票）的应用：资源会把端口给所有能用这个资源的人。每个会话至多 4 条，随会话消失；不算成员"能用的"（收回不结束会话）；已经开着的连接不追，由服务自己断；规则放不下时拒绝（`NPF_EBUSY`），会话原来的规则不动 |
| 应用自己的数据 | `npf_app_data_get` / `_set`：local.json 的 `app` 对象里按键存放应用自己的 JSON（键 1–47 个 `a-z 0-9 _ - .`，至多 8 个，值至多 64 KB、必须是合法的 JSON；`NULL` 删除），随即写盘（`NPF_ESAVE` 同上）；库不解读它们。npf 程序的 applink 用键 `applink` 记本机应用的登记与关掉的资源 |
| 设置 | `npf_config_get`（未知键 `NPF_ENOENT`；`password`、`cred`、`model_cred`、`direct_psk` 显示 `(hidden)`；缓冲区不足 `NPF_ETOOBIG`）；`npf_config_set`（`NPF_OK` 或 `NPF_ESAVE` 时值已采用，`*restart` 说明何时生效：0 即时，1 是启动时设置、下次启动生效；模块的键看它有没有 `NPF_K_LIVE`） |
| 诊断（JSON，调用方 `npf_free`） | `npf_status_json`、`npf_status_json_redacted`（给不是 npf 自己用户的读者：不带模块标为秘密的字段——npf 的账户模块的恢复码、新终端显示的数字；写秘密的模块用 `npf_out_ksecret`，2026-11-27）、`npf_config_json`（可即时修改的设置）、`npf_log_json`、`npf_sessions_json`、`npf_public_json` |
| 命令 | `npf_command(argv)`：库自己的 `set`、`netcheck` 和程序的模块的命令，结果文本和退出码交给回调 |
| 平台请求 | `npf_request(type, data, key_proof, cb)`：账户、设备、分享码等请求（信令协议的 `account_*`、`device_*`、`share_resolve` 等），应答 JSON 整个交给回调。库不知道这些名字：任何类型都照原样发出，带信封字段 `app`，平台只处理其中的平台请求，库自己的信令回 `unsupported_type`；账户会话和证书由库按平台的 `account` 事件保存（信令协议 0.66）。2026-12-06 起库又不认识任何请求名（2.20 至 2.32 之间它接管过登录、退出与账户的写请求）：`npf_request` 只检查 `data` 是一个 JSON 对象，`key_proof` 不为 0 时加上这条连接的密钥证明（`sign_pub`、`key_sig`） |
| 账户的登录与退出（2026-12-06） | `npf_account_login(type, data, cb)`：`type` 是平台的一种开始会话的请求（`account_login`、`account_register`、`auth_finish`、`password_reset_finish`、`hosted_login`；库里没有这张表，不核对名字，原样发出），库加上连接的密钥证明，只在应答里认会话状态；除了凭保存的账户证书续用，账户会话只这样开始（平台另外推来的不采纳）。`NPF_ESTATE` 不在线；`NPF_EUNAVAIL` 平台的 `welcome` 的 `acct` 低于 3（什么都不发，状态的 `platform_mismatch`；托管客户端不查），或 `NPF_PEERS=OFF` 的构建；`NPF_EBUSY` 上一次退出还没到平台。`npf_account_logout(cb)`：第 12 节“退出”。登录只证明账户的密码；批准、主设备、恢复码不是库的接口：程序的一个模块持有这台终端的凭据并交给库（第 12 节的账户接缝），没有这样一个模块的程序可以登录、列出设备，呼不出去 |
| 应用数据 | `npf_session_send` |
| 服务（第 11 节） | `npf_service_open`、`npf_service_answer`、`npf_service_cancel`、`npf_service_wait`；回调 `service_request`、`service_cancel`、`service_wait` |
| 数据通道 | `npf_channel_open`、`npf_channel_send`、`npf_channel_pause`、`npf_channel_close`，回调 `channel_open`、`channel_data`、`channel_writable`、`channel_closed` |
| 音视频 | `npf_media_open`、`npf_media_send`、`npf_media_stats_get`、`npf_media_close`，回调 `media_open`、`media_frame`、`media_closed` |

**常用返回码**：

| 返回码 | 调用方应如何理解 |
|---|---|
| `NPF_OK` | 本次操作成功；创建对端不代表会话已经建立 |
| `NPF_EINVAL` | 参数、选项组合或格式不合法 |
| `NPF_ENOENT` | 对象或配置键不存在 |
| `NPF_ESTATE` | 当前状态不能执行，例如尚未启动、运行已结束或会话未建立 |
| `NPF_EUNAVAIL` | 构建、角色或选项未提供该能力 |
| `NPF_ETOOBIG` | 缓冲区、列表容量或消息长度不符合限制 |
| `NPF_ENOMEM` / `NPF_EFAIL` | 内存不足或其他失败；有 `err` 参数的接口会尽可能提供说明 |
| `NPF_EBUSY` | 对象数量或发送队列达到上限 |
| `NPF_ESAVE` | 已生效，但文件（local.json、设备的 state.json、登录的 login.json 或模块自己的文件）还没写下：`npf_save` 写下它（state.json 与 login.json 库自己也每 5 秒重试） |
| `NPF_EEXIST` | 对端目标或名字冲突 |
| `NPF_EREADONLY` | 操作受来源限制，例如修改固定资源、删除平台对端 |
| `NPF_EFORBIDDEN` | 服务：对方没有这个 `app` 资源或不许本端用（两者分不出）；本端是服务的主叫而开了通道或 `slots` 以外的流 |
| `NPF_EREFUSED` | 服务：对方的应用拒绝了（回调的 `body_json` 可以说明原因） |
| `NPF_ETIMEOUT` | 服务：对方的应用没在时间内答复 |
| `NPF_EVERSION` | 服务：对方的资源不说这个协议版本 |
| `NPF_EACCOUNT` | 所有者只来自登录的设备上没有账户会话：不能新建对端（`err` 以 `need_account` 开头；`NPF_CONFIGURED` 的除外，第 12 节） |
| `NPF_EKEEP` | 被拒绝，什么都没变：要先写下才算数（给出去的修改、退出登录要先记下的东西，以及 `npf_resource_grants_narrow` / `_drop`）而文件写不进或状态会超出上限；`npf_save` 帮不上，要重新调用（见“保存结果”） |

创建对端或转发返回 `NPF_OK`、`NPF_ESAVE` 时输出新 ID；同目标对端的 `NPF_EEXIST` 输出已有 ID，名字冲突输出 0。同一对端上的重复转发返回 `NPF_EINVAL`。`npf_media_open` 同样经输出参数给出新流的编号。

`npf_config_set` 成功只有 `NPF_OK`（保存失败为 `NPF_ESAVE`），没有正的返回值；`*restart`（不需要时传 NULL）为 1 表示该配置属于启动时设置，下次启动才生效，不表示本次已经保存。若传 `save = 0`，应用仍需另行保存或在下次创建实例时提供配置，单纯重启不会保留本次修改。

**上限**：`NPF_PEER_FORWARDS_MAX`（64）、`NPF_RESOURCES_MAX`（32）、`NPF_PEERS_SAVED_MAX`（256）、`NPF_PAIRINGS_MAX`（256）、`NPF_PASSWORD_MAX`（127）、`NPF_NAME_MAX` / `NPF_NICK_MAX`（32 / 128 字节）、`NPF_ROOTS_MAX`（2）。`NPF_PEERS_SAVED_MAX` 数的是 local.json 里全部对端记录，包括只有名字或固定公钥的。

**常量**：日志级别 `NPF_LEVEL_TRACE`、`DEBUG`、`INFO`、`WARN`、`ERROR`；`NPF_PROTO_TCP` / `UDP`；会话路径 `NPF_PATH_DIRECT`、`UDP_RELAY`、`WS_RELAY`；NAT 类型（`npf_node_info.nat`）`NPF_NAT_UNKNOWN`、`EIM`、`ADM`、`APDM`；会话结束 `NPF_END_LOCAL`、`PEER`、`LOST`、`REFUSED`、`UNREACHABLE`、`PLATFORM`、`OTHER`；转发失败 `NPF_FWD_WHY_NONE`、`PORT_IN_USE`、`BIND`、`FORBIDDEN`、`TOO_MANY`、`REQUEST`、`OTHER`。`npf_peer_info` 另有 `end_reason`（上次会话的 `NPF_END_*`）、`session`（现在的会话）、`nforwards`、`ctx`；`npf_forward_info` 另有 `refused_why`（最近一次被拒的目标）与 `ctx`。

**命令**（`npf_command`，参数按词给出）。回调里的退出码：0 完成，1 失败，2 命令或参数不对，3 已完成但 local.json 没写入。库自己的命令只有两条，优先于模块的命令：

| 命令 | 作用 |
|---|---|
| `set KEY VALUE [--no-save]` | 同 `npf_config_set`，结果是一行文字 |
| `netcheck` | 网络变了：节点立即重新检查（App 用） |

其余命令（npf 的 `status`、`id`、`get`、`log`、`resource`、`show`、`passwd`、`unpair`、`owner-reset`、`dump`、`stop` 等）是程序的模块（第 12 节），在本节的函数上给出人看的文字；没有注册模块时 `npf_command` 对它们回答 `unknown command`，状态、设置、日志、资源、配对用对应的函数（`npf_status_json`、`npf_config_get`、`npf_log_json`、`npf_resource_*`、`npf_pairing_*`）。

**状态 JSON**（`npf_status_json`）的主要字段：`version`、`number`、`role`、`online`、`server`、`account`、`enroll`、`nat`、`udp_port`、`lan_addrs`、`resources`（本机发布的）、`peers`（每个对端的 `peer_id`、`connect`、状态、它发布的资源，`mappings` 为转发：`id`、`kind`、`proto`、`listen_host`、`port`、`listen_port`、`target_host`、`target_port`、`state`、`conns`，人起的名字 `title`）、`sessions`、`calls_out` / `calls_in`。对端的状态是文字 `status`，转发的 `state` 为 `waiting`、`up`、`failed`；`role` 只对有编号的节点是 `node`。系统的本地网络隐私拦下了发往本机局域网的发送时（macOS、iOS：程序没有「本地网络」权限，`sendto` 报 "No route to host"）另有 `local_network`: `"blocked"`（2026-11-16）：记的是整个进程（权限属于程序；macOS 按负责的进程判断，App 的权限管它启动的程序），最后一次被拦后一小时内都有，其间有一个发往局域网的数据报发出去了就立即去掉；程序据此告诉用户去哪里打开（`sys.h` 的 `npf_lan_note` / `npf_lan_blocked`）。

## 10. 事件

`npf_callbacks` 里有两个事件回调：`event(user, name, json)` 收到事件的名称和 JSON 详情，`session(user, session, up, info)` 收到会话的建立和结束。

| 事件 | JSON | 说明 |
|---|---|---|
| `online` | `{"server", "account_id"}` | 登录了平台（`server` 为服务器编号，数字；`account_id` 为账户会话，没有为 null） |
| `offline` | `{"why"}` | 信令断开，库自己重新登录 |
| `enrolled` | `{"number"}` | 注册成功（第 5 节；编号为十进制字符串） |
| `enroll_failed` | `{"error", "reason", "retry_in"}` | 平台拒绝注册，`retry_in`（数字）秒后库自己重试 |
| `account` | `{"account_id"}`，有会话时另有布尔 `approved`（`online` 也带这两项） | 账户会话开始或结束（null），或本终端批准与否变了 |
| `user_data` | `{}` | 所有者只来自登录的设备：账户的对端与它们的记录刚被删除（退出、被另一个账户接管、在别处被移出账户；第 12 节）。程序据此丢掉自己按对端保存的东西 |
| `peer_done` | `{"peer", "why"}` | `peer` 为对端的目标文字（`318204776`、`host:9000`）。对端放弃了：`NPF_CONNECT_ONCE` 的会话结束，或需要应用处理（`npf_peer_get` 的 `state` 为 `NPF_PEER_ENDED`，`needs` 说明缺什么） |
| `forward` | `{"peer", "spec", "up", "why"}` | 转发的状态或端口变了（`spec` 如 `-L ...`、`-D ...`、`-R ...` 或模块的写法；`up`：true 可用；失败时 `why`）；当前状态用 `npf_forward_get` 查 |
| `resources` | `{"session", "resources", "name", "until", "temp"}` | 对端发布的资源（会话建立时和资源或名称更新时）：`session` 为数字，`resources` 为数组，每项 `{"name", "target", "type"}`，设了才有 `title`、`svc`、`desc`、`path`（`app` 资源另有 `proto`、`up`、`caps` 或成员的 `can`），来自 npf.conf 的有 `"fixed": true`；`name` 是对端自己的名称（`npf name`，已清理，只用于显示；没有为空串）；`until` 只在本节点是对端的成员、且有到期时间时出现（Unix 秒，security.md 8.6"有效期"）；`temp: true` 只在这次是用只限当次会话的分享码连上时出现（库已不把对端当作已配对：不存它的公钥）。状态 JSON 的 `peers[]` 里是 `remote_name` 与 `role`（本节点在对端那里是 `admin` 还是 `member`；没说为 `null`），以及最近一次会话说的 `temp: true`（只在是时出现）与 `until`（Unix 秒，只在有时出现），界面据此写"到 12 月 8 日"、认出协助码的会话 |
| `network` | `{"why"}` | 进程被挂起过、本机地址变了：库已经在检查并修复连接 |
| `platform` | `{"type", "data"}` | 平台推送的事件，`data` 原样，没有为 null（[信令协议](../protocol/signaling.md)）；`upgrade` 例外：`data` 是库记下的升级信息 `{"required", "min", "latest", "url", "notes", "manifests"}`（有值的才有；`url` 与 `manifests` 只有 https 的；欢迎消息与拒绝登录带的也这样送达） |
| `changed` | `{}` | 状态（`npf_status_json`）变了，不含内容。同一轮事件循环里的多次变化只发一次，在那一轮结束之后发，所以收到时读到的状态已经包含全部变化。时钟和计数（`uptime_s`、会话的 `rtt_ms`、字节数等）自己在变，不算变化。给显示状态的程序用（npf 的控制接口据此应答挂起的 `GET /v1/status?since=`）；不用它的程序忽略即可 |
| `stopped` | `{}` | 运行结束：最后一个事件 |

模块的事件（第 12 节）也经 `event` 送达。会话建立时 `session` 的 `up` 为 1，`info` 为 `{"session", "peer", "path", "direction", "call_id"}`：`session` 为数字；`peer` 为对方编号，或 `key:` 加密钥指纹，握手前为 `-`；`path` 为 `p2p`、`relay`、`relay (binding)`、`ws relay`、`direct` 或 `none`；`direction` 为 `out` 或 `in`；别人呼入本端的会话另有 `app`（对方程序的 `名字 版本`，知道时才有）和 `"hosted": true`（托管客户端）。`npf_sessions_json` 的每项与它相同；结束时 `up` 为 0，`info` 为 `{"why"}`，它的媒体流随之结束。

**规则**

- 回调在实例线程中串行执行，由库在产生事件的工作里直接调用，不排队。任何回调里都可以删除对端（`npf_peer_remove`），包括这个对端自己的 `peer_done` 和 `forward`：对端在下一轮才释放，库里还在处理它的代码看到它已删除就停下，之后不再有它的事件；
- `forward`、`peer_done` 的 `peer` 是对端的目标名（编号或 `HOST:PORT`），`npf_peer_find` 得到 ID，`npf_peer_get` 读出 `ctx`。事件里不带 `ctx`；
- 对端的其他状态变化（连接中、退避等待）、对端或转发被删除、单条连接被对端拒绝都没有事件：需要时用 `npf_peer_get`（`state`、`needs`、`retry_in_ms`）和 `npf_forward_get`（`refused`）查询；
- 新建转发时它的 `forward` 事件（`"up": false`）在 `npf_start` 之前就会送达；会话回调只在运行中出现。`session` 的建立先于这个会话的 `data`、数据通道和媒体回调；
- 库不负责释放 `ctx`，事件也不用它：删除对象（`npf_peer_remove`、`npf_forward_remove`）返回后应用即可释放它的上下文；对端的会话结束仍经 `session` 回调送达。运行结束（`stopped`）或 `npf_destroy` 返回之后，应用释放剩下的上下文。从未运行的实例不会产生 `stopped`。

`data`、数据通道与媒体的回调和 `log` 按各自用途调用。

## 11. 应用数据、数据通道与音视频

**应用数据**：`npf_session_send` 在会话控制通道上发送，可靠、有序，每条不超过 16384 字节；对方通过 `data` 回调接收。它优先于端口转发数据，适合小型业务消息和通知；持续的大流量传输应使用数据通道或转发，避免占用控制通道。

**数据通道**

数据通道和媒体流是同一件事的两种用法：都是会话里一条自己的 AnLiu 流，媒体流按帧、半可靠，数据通道按字节流、可靠（AnLiu 的 `ANL_RELIABLE` 字节流模式，像 TCP）。

- 打开：`npf_channel_open(n, session, &opt, &channel)` 在 `channel` 里给出通道编号；对方的 `channel_open` 回调收到服务号与 `tag`（应用自定的通道类型，0–59；0 是服务的主通道，由库开，不经这个回调），返回 1 接受、0 拒绝（没有这个回调时全部拒绝）。被拒绝时打开方收到 `channel_closed`；
- 服务（2026-11-07，security.md 8.6"资源范围"，数据通道第 14 节）：通道与媒体流都属于一次服务。主叫 `npf_service_open(n, session, res, proto, body_json, cb, user, &service)` 请求被叫的一个 `app` 资源（`NPF_RES_APP`，没有目标，`svc` 为服务类型；`proto` 是主叫从资源的协议版本列表里挑的一个，资源没有列表时为 NULL；`body_json` 是 JSON 对象，至多 `NPF_SERVICE_BODY_MAX` 即 8192 字节，NULL 为没有），`service` 里立即给出服务的编号（实例内唯一，同通道编号；线路上的服务号 0..15 由库选，应用看不到），回调 `cb(user, rc, service, body_json, slots, nslots, channel)` 在实例线程上来一次：`NPF_OK` 带应用的应答、留给它的位置（`npf_slot {tag, n}`：至多 `n`（1..30）条这个 tag 的流同时开着，至多 `NPF_SERVICE_TAG_MAX` 项）与主通道的编号；否则 `NPF_EFORBIDDEN`、`NPF_EUNAVAIL`（对方没有应用在接）、`NPF_EVERSION`、`NPF_EREFUSED`（`body_json` 是对方应用的原因）、`NPF_ETIMEOUT`、`NPF_EBUSY`（对方的服务或流到了上限）、`NPF_ESTATE`（会话结束了）或 `NPF_EFAIL`。只有会话的主叫请求（被叫调用是 `NPF_EUNAVAIL`），一个会话至多同时 `NPF_SERVICES_MAX`（16）次，再多 `NPF_EBUSY`；被叫的库先按资源与主叫的角色、范围检查（`npf_res_access`，没有这个资源也是 `forbidden`），应用没在运行（`up` 为 0）或没有 `service_request` 回调为 `unsupported`，协议版本不对为 `version`，通过后调 `service_request(user, session, service, res, svc, proto, can_json, body_json)`（`svc` 是资源的服务类型）（`can_json` 是对方在这个资源上被授予的功能，JSON 数组，应用照它执行），应用在 60 秒内 `npf_service_answer(n, service, accept, body_json, slots, nslots, &channel)`（`accept` 为 1 接受、0 拒绝；-1 是这里其实没有应用在接，例如宿主程序的应用刚退出，主叫得到 `unsupported`，即 `NPF_EUNAVAIL`；60 秒到了、主叫撤回（`svc_cancel`）或会话结束时，库调 `service_cancel(user, session, service, timeout)`：`timeout` 1 是 60 秒到了，应用关掉它的确认框；之后的答复回 `NPF_ENOENT`；主叫在答复之前用 `npf_service_cancel(n, service)` 撤回，之后不再有它的回调；答复之后结束服务仍是关主通道；应用要先问人时，被叫可以 `npf_service_wait(n, service, left_s)`（1..60，超出 `NPF_EINVAL`；已答复、已撤销的 `NPF_ENOENT`；超过这次请求还剩的时间时取后者）告诉主叫至多还要等几秒，主叫的应用在应答之前得到回调 `service_wait(user, session, service, left_s)`，只是提示、两边的计时不变），接受时 `channel` 是库为这次服务开的主通道（开不了时回 `NPF_EBUSY`，主叫得到 `NPF_EBUSY`）。主通道就是这次服务：任一方 `npf_channel_close` 它，或收到它的 `channel_closed`，服务就结束，库关闭属于它的其他通道与流（各自的 `*_closed` 回调照常）。之后被叫用 `npf_channel_open` / `npf_media_open` 为这次服务开通道与流（`opt.service` 必填，`opt.tag` 1..59，超出 `NPF_EINVAL`；服务不在这个会话里或已经结束 `NPF_ENOENT`），主叫只能在 `slots` 里开媒体流（开通道或别的 tag `NPF_EFORBIDDEN`，那个 tag 已经开满 `NPF_EBUSY`）；`channel_open` / `media_open` 回调是 `(user, session, service, id, tag)`。对方开在 `slots` 以外的、不属于在用服务的流库直接关掉，不问应用。主叫在应答之前就收到的流先留着，主通道交给应用之后才交出；
- 双向：接受之后双方都在这个通道上 `npf_channel_send`、都从 `channel_data` 收；
- 发送：`npf_channel_send(n, channel, buf, len)` 把 `len`（1 到 `NPF_CHANNEL_BUFFER`）字节整个排进发送队列，或一个也不排。与其他接口一样在实例线程上执行、调用方等待，但不等网络：返回后缓冲区可以复用；
- **背压**：通道里还没被对方确认的字节达到 `NPF_CHANNEL_BUFFER`（2 MiB）时返回 `NPF_EBUSY`，降到一半以下时 `channel_writable` 回调通知，应用再发。没被拒绝过就不会有 `channel_writable`；
- 接收：`channel_data(user, channel, buf, len)` 按顺序收到字节；这是字节流，回调的切分与发送方每次 `npf_channel_send` 的大小无关，应用自己定消息边界。每次回调最多 64 KiB；
- 暂停：`npf_channel_pause(n, channel, 1)` 后不再有 `channel_data`，对方的字节在本端 AnLiu 里等着，窗口满了对方的发送就慢下来，最后得到 `NPF_EBUSY`；`npf_channel_pause(n, channel, 0)` 继续，等着的字节随即送达。适合写得比收得慢的场合（例如写磁盘）；
- 关闭：`npf_channel_close` 之后这个通道在本端就没有了（编号作废，也不再有 `channel_closed`），但已经发出的字节照样送完：对方先收到全部字节，再收到 `channel_closed`。对方还在路上的字节丢弃。对方一直暂停、字节送不完时最多再等 30 秒；会话结束时没送完的丢失；
- 对方关闭、拒绝或会话结束时收到 `channel_closed`；之后 `npf_channel_send` 返回 `NPF_ENOENT`（对方已关闭而回调还没到时为 `NPF_ESTATE`）；
- 数据通道和媒体流的编号互不通用：`npf_media_send` 用在数据通道上返回 `NPF_ENOENT`，反过来也一样。

**选项**（`npf_channel_opt`，用 `npf_channel_opt_init` 初始化）：

| 选项 | 默认 | 说明 |
|---|---|---|
| `service` | 必填 | 所属的服务（`npf_service_open` 或 `service_request` 的编号） |
| `tag` | 必填 | 通道类型 1..59，对方据此决定是否接受 |
| `prio` | 2 | 0（最先）到 3；与端口转发的数据相同，音视频（1）优先于它 |

**数据通道的限制**

- 一个实例全部会话合计最多同时 64 个（`NPF_CHANNELS_MAX`），包括对方打开的，与媒体流的 64 路分开计；
- 一个会话里每一方打开的媒体流与数据通道合计最多 30 条（AnLiu 每个连接 64 条流）；超限返回 `NPF_EBUSY`；
- 每个通道的接收窗口与媒体流相同，512 段（约 600 KB），单个通道的吞吐约为 600 KB / 往返时延（往返 100 ms 时约 6 MB/s），需要更快时可以开几个通道并行；端口转发的数据流窗口是它的 8 倍；
- 直连、UDP 中转与 WS 中转都一样，会话换路径时通道不断。

**媒体流**

- 打开：`npf_media_open(n, session, &opt, &media)` 在 `media` 里给出流的编号；对方的 `media_open` 回调收到服务号与 `tag`（应用自定的流类型，1–59），返回 1 接受、0 拒绝；
- 发送：`npf_media_send(n, media, flags, frame, len)`，`flags` 可带 `NPF_FRAME_KEY`。其他线程调用时复制帧并排队，`NPF_OK` 表示已接受入队，不保证之后一定发送；实例线程内调用直接提交帧并返回结果，不等待网络传输完成。函数返回后应用可复用输入缓冲区；
- 接收：`media_frame` 回调收到帧和 `npf_frame_info`（`frame_no`、`flags`、`lost_before`：上一帧之后丢了几帧，可以直接驱动解码器）；
- 关闭：`npf_media_close`；会话结束时它的流随之关闭；
- 统计：`npf_media_stats_get` 给出 `target_rate`（同一会话所有媒体流共享的建议发送速率，字节/秒）、往返时延、丢弃与 FEC 恢复统计、对方报告的帧时延与抖动、`capacity_short`（路径容量不足）、`bw_estimate`（拥塞控制估的瓶颈带宽，字节/秒）与 `bw_app_limited`（发得比它少：路径可能还能多走，估值只是下限）、`frames_sent` 与 `send_wait_ms`（开始发出的帧数和它们在发送队列里等待的毫秒数，都是累计值，应用取两次的差得出平均等待；过期没发出的帧计入 `frames_dropped`）、`path_rate`（路径按现有证据能承载的速率，字节/秒，不低于 `target_rate`：编码器发得少时 `target_rate` 停在它实际发送量附近，`path_rate` 不受此限，除非目标是被排队、丢包或送达不足压低的；用来定一次突发——关键帧——的大小，不用来定编码器的持续码率）。

**选项**（`npf_media_opt`，用 `npf_media_opt_init` 初始化）：

| 选项 | 默认 | 说明 |
|---|---|---|
| `service` | 必填 | 所属的服务 |
| `tag` | 必填 | 流类型 1..59，对方据此决定是否接受 |
| `prio` | 1 | 0（最先）到 3；端口转发的数据是 2 |
| `max_age_ms` | 500 | 帧在这么久内没发出就丢弃（从 `npf_media_send` 调用时算起） |
| `drop_until_key` | 0 | 丢了一帧后一直丢到下一个关键帧 |
| `fec`、`fec_ratio` | 自动、自适应 | 前向纠错：开关与每 100 包的固定冗余数 |
| `latency_rtt` | 0 | 接收方可以为一帧等几个往返 |
| `rcv_drop_until_key` | 0 | 要求对方接收时丢帧后跳到下一个关键帧 |

**限制**

- 一个实例全部会话合计最多同时 64 路（`NPF_MEDIA_STREAMS_MAX`），包括对方打开的；超限返回 `NPF_EBUSY`，关闭后可以再开；每一方每个会话最多同时打开 30 路；
- 单帧不超过 `NPF_MEDIA_FRAME_MAX`（4 MiB）；
- 每个实例从其他线程排队等待的帧最多 `NPF_MEDIA_SEND_QUEUE`（16 MiB）或 4096 帧，超过返回 `NPF_EBUSY`，由应用决定丢帧还是降码率；
- 一路就是一条 AnLiu 半可靠流，直连、UDP 中转与 WS 中转都一样（2026-10-28 起；会话换路径时流不断）。WS 中转上 AnLiu 的载体不丢包：FEC 不发校验包，丢帧只来自超龄。

## 12. 扩展：模块

模块用于扩展库内部的命令、配置键、平台事件处理、状态字段和转发类型，需要与 libnpf 源码一起构建。模块代码由应用维护，用 `npf_register_module` 注册。如果业务只需要连接、转发、消息或媒体，直接使用 `npf.h` 即可，无需编写内部模块。

**所有者是登录的账户**（2026-11-18，signaling.md"设备的所有者是登录的账户"）

模块在 `create` 里设 `n->by_login = 1`（npf 的 console 模块对自己领编号的电脑、手机这样设；用厂商凭证的设备、`NPF_ROLE_DIRECT` 不设），之后由库执行下面的规则（`src/api/userdata.c`）；不设时库的行为与以前完全一样。

- **所有者**：被叫（`npf_callee.by_login`）不接受 `bind_approve`（`by_login`）；平台在 `welcome` 与 `account` 事件里说的所有者（连同 `owner_op`），只在它是本机登录着的账户（没有会话时是 `local.json` 记的账户）时采用（`npf_callee_owner_said`），别的拒收并发 `owner_reset{account, op}`；所有者的账户公钥取本机终端认的那一把（账户模块交来的凭据里的，`npf_callee_owner_key`，device-account.md 0.5）。不设 `by_login` 的设备只采用自己签过、仍有效的绑定声明的账户。**账户会话只认本程序带来的**：本机经 `npf_account_login` 发出的登录请求在途时平台给的，或与本机存着的账户证书同一账户的；平台推来的别的账户号一律当作会话结束（`node_signal.c` 的 `session_of`）；
- **账户的数据**是 `local.json` 里属于这台机器的东西：用户打开的对端和它们的名称、昵称、转发、模块的键（如"我的应用"），`local.json` 顶层的 `account` 记着它们是哪个账户的，`account_login` 是那个账户的登录名（只为显示）。**账户能用哪些设备不在这里**（2026-11-18）：那是各台设备的名单和平台的 `device_list`，本机不保存对方的公钥作为授权，每次连接先向平台取凭证（security.md 9.4）。程序配置里的对端（`npf_peer_opt.flags` 带 `NPF_CONFIGURED`，不能与 `NPF_PERSIST` 同用；npf 的 `run --node`）不属于账户，记录带 `"conf": true`，不受下面的限制：它们是机器对机器的连接，按密钥配对（公钥存在记录里），被叫要打开 `machine_peers`；只有一种例外：这样的对端既没有存着的公钥、也没有给口令，而本机有账户会话时，按登录的账户去连（`grant_get`；例如有人登录的电脑上的 `npf start --node 编号`）；
- **没有账户会话**时（`npf_user_anon`）：`npf_peer_create` 返回 `NPF_EACCOUNT`（`err` 以 `need_account` 开头），保存的对端不恢复；模块用 `npf_user_hidden(n, 记录)` 判断一条记录现在该不该列出、使用；
- **有会话而终端没有批准**（`npf_user_approved(n)` 为 0；1 已批准；-1 没有会话；2026-11-21，device-account.md 0）：`npf_peer_create` 返回 `NPF_EACCOUNT`（`err` 以 `terminal_unverified` 开头），已有的对端停在 `terminal_unverified`（`npf_why_needs` 给 `NPF_NEED_APPROVAL`），批准之后库自己重试。**账户的信任不在库里**（2026-12-06，平台的设计文档 account-slim.md 第 5 节）：库只管登录会话（`src/api/session.c`：谁登录着、这次登录还在不在、平台对这次登录说的会话状态、退出与待结清的退出；自己的文件 `data_dir/login.json`：`account`、`lid`、待结清的退出，第一次启动时从 0.9.34 及以前的 `terminal.json` 取），这把终端密钥能不能代表账户（账户私钥、`tcert`、批准的确认通道、主设备、恢复码、重置信任）是程序的一个模块的事：npf 的账户模块（在 npf 自己的仓库里，不属于 libnpf；状态在 `data_dir/terminal.json`，命令 `terminal`、`account`）。两者之间只有 `npf/module.h` 的**账户接缝**：
  - 库 → 模块：钩子 `session(n)`：会话状态到了、变了、没了，或本机登录着的账户变了（退出、换账户）都调。`npf_account_local(n)` 是本机登录着的账户（`login.json` 记的，没有会话时也有；0 没有），`npf_account_session(n)` 是平台对这一次登录最近说的（`npf_acct_sess`，`npf/node.h`；没有会话时 `NULL`）。程序启动时不调钩子：模块在自己的 `create` 里读这两样；
  - 模块 → 库：`npf_account_cred_set(n, &cred)`：模块认定这台终端持有的凭据（账户、`gen`、`kgen`、`apk`、`tcert`；`NULL`：没有被批准，或没有人登录），本机记着的，不随会话的有无而变，库只放在内存里：模块在 `create` 里和每次变化时交来。“已批准”就是这份凭据属于会话的账户：库凭它回答 `npf_user_approved`、调 `account` 钩子，在账户凭证的呼叫与配对里出示 `tcert`，并把账户公钥交给登录即所有者的电脑自己的被叫一侧（登录失效而数据锁着的电脑仍是所有者的设备，所以没有会话时也留着）。这个入口不在 `npf.h` 里：只用 libnpf 的程序不能自己给自己发凭据；
  - 模块自己发账户的请求（`npf_node_request`；平台事件 `terminal`、`terminal_msg` 经 `event` 钩子到模块），库不认识这些请求。应答里带会话状态的（`account_get`，提交请求 `primary_init` 等）交回库：`npf_account_session_take(n, j, d)`，库收下、在返回之前调 `session` 钩子（返回 0；-1：里面没有状态，或不是本机这次会话的）；
  - **旧的状态不收**（`npf_acct_sess_older`，signaling.md“终端”）：同一次登录（`lid` 相同）的一份状态，`gen` 更小，或 `gen` 相同而 `pseq`、`tv`、恢复码密文的版本有一个更小，就是在手里这一份之前读出的：库不收，模块也听不到。`account` 事件、`account_get` 与登录请求的应答、`npf_account_session_take` 都过这一条；welcome 的照收。模块跨重启留着的东西仍由它自己判断（一次运行的第一份状态可以比它上次见到的旧）；
  - 模块自己的文件上一次没有写成：钩子 `save(n, now)`，`now` 为 1（`npf_save`）现在写，为 0 只回答有没有欠着的；返回 0，或 -1 没有写成。

  只用 libnpf、不带这样一个模块的程序可以登录账户、列出设备，但不会被批准，呼不出去（平台对登录着而没批准的终端的呼叫一律拒绝）。新终端显示的数字、恢复码、确认通道失败后的等待、`primary` 与 `has_primary` 等状态字段和命令由账户模块给出，不是库的；`NPF_PEERS=OFF` 的构建（只被叫的设备）没有账户登录，这些接口都回答“没有”（`src/api/session_none.c`）；
- **已锁定**（`npf_user_locked`：有所有者、没有会话，即会话是被动失去的）：记录保留、对端离开运行；同一个账户再登录，保存的对端恢复。库在这时给 `npf_account_login` 的登录请求加上 `"takeover": true`（调用方的 `data` 里已有 `takeover` 时原样发出）：程序应当先告诉用户这台设备属于谁、登录别的账户会删掉什么；
- **删除**（`npf_user_wipe`）：另一个账户登录了、在别处被移出账户（上线后平台既不给会话也不给所有者）、退出。在本地删掉账户的对端与记录（事件 `user_data`）。不通知任何设备（原来的隧道内 `leave` 已去掉）：设备上记的是账户，不是这台终端，终端的撤销由平台通知它们（signaling.md"撤销的生效"）；
- **退出**：`npf_account_logout(n, cb, user)`（2026-12-06；此前是 `npf_request(n, "account_logout", …)` 由库接管；device-account.md 0.7）：先在 `login.json` 的**同一次写**里存下待结清的退出 `{account, lid}`、把本机登录着的账户清成没有（写不成：`NPF_EKEEP`，什么都没变，没有退出），再调模块的 `session` 钩子（账户模块随即清掉账户私钥与 `tcert`：它的文件记的账户不是 `npf_account_local` 说的那个，它一见到就整份清掉，程序恰好在这中间结束的，下次启动时它的 `create` 里补上），再删除账户的数据（同上）、本机的所有者，然后发 `account_logout {account, lid}`；离线也能做，回调在之后的一轮循环里得到合成的应答 `{"status": "ok", "data": {"later": true, "kept": true}}`（不在 `npf_account_logout` 里面回调）；不知道登录号（只能按设备密钥退出，`account_logout {}`）又离线时没有可留到下次登录的东西，应答是 `{"later": true, "kept": false}`：平台还没听说，可能仍把设备算在原账户名下（`device_owned`），调用者联网后再请求一次（2026-11-30）。结清之前每条连接的 `login` 都带 `logout`，`account_logout` 答成功或带着它的 `login` 被接受后删掉。节点的连接上，离线退出留下的 `owner_reset` 还没发出时登录返回 `NPF_EBUSY`（已经发出的排在登录之前，不拦）。不是 `by_login` 的程序里 `npf_account_logout` 只结束平台的会话（不在线：`NPF_ESTATE`）；
- **节点身份的一次性客户端连接**（`NPF_ROLE_CLIENT` 的实例用着有编号的身份：npf 没有后台进程时的 `npf account …`）：平台在这样的连接上不改节点的所有者，所有者也不在它的 `welcome` 里。这里的退出照常发 `account_logout`（会话吊销），所有者置 `owner_reset_pending`，由节点自己的连接下次登录时告诉平台；这里的登录不受待上报的重置限制：节点下次登录时带着新会话，平台接受它（所有者就是这个账户）即说明没有要忘的，重置作废（`npf_callee_owner_said` 的 `session`）。平台记着的所有者是**另一个**账户时，那次登录的会话不被接受，重置发出后设备没有所有者，要在节点在线时再登录一次；
- 没有标记的旧记录（以前版本留下的）归第一个登录的账户；
- 被叫一侧（`npf/callee.h`）：`npf_callee_as(d, 会话, &行)` 给出会话在名单上的身份（`NPF_AS_OWNER`、`NPF_AS_ADMIN`、`NPF_AS_MEMBER`、`NPF_AS_NONE`：直连、托管客户端、待交公钥的会话、来历已不在的会话；角色在接纳时定下，见 device-account.md 0.5），`npf_callee_admin_session` 判断它能不能远程管理，`npf_callee_remove_refused(d, 会话, 行号)` 与 `npf_callee_bind_refused` 给出拒绝的原因（NULL 为允许）：模块自己的隧道内请求按人授权时用它们，不要看会话是凭什么接纳的；
- `npf_status_json` 多出 `owner`（字符串或 null；`account` 是会话的账户或 null）、`approved`（布尔；没有会话时 null）、`locked`、`owner_login`（所有者的登录名，知道时总是给，不知道时 null：会话的账户就是所有者时是它的登录名，锁定时是此前记下的，绑定来的所有者是平台经 `list_names` 给被叫的脱敏登录名）、`unpaired`（被叫名单的行数）。
- **启动时按本机存着的显示**（2026-11-24，0.9.20 的报告：登录着的电脑启动时先显示“你没有登录”，主设备先显示“等主设备批准”）：这次运行的第一个会话来之前（平台连不上、慢），`account` 是本机存着的登录（`account.cert` 里客户证书的账户，`npf_node_cert_account`；会话被平台结束时证书随之删掉），`account_login` 是 `local.json` 记的登录名；`approved` 按账户模块在 `create` 里交来的凭据（2026-12-06；此前库自己读 `terminal.json`）：`login.json` 记的账户就是这个账户时，有它的凭据为 true、没有为 false，不是这个账户的记录为 null；`primary`、`has_primary` 是账户模块的字段，不是库的；`account_session` 为 false；会话来了（`account_id` 不为 0）就是节点的 `approved`，`account_session` 为 true。这些**只用于显示**：放行仍只看会话（`npf_user_approved`、节点的 `approved` 与 `acct_keyed` 都要有会话），本机记录不放行任何东西。没有登录过时这几项都是 null。
- **会话状态一到就采纳**（2026-11-28；`control.sh` 的自动启动在机器忙时失败过一次：`npf node add … --once` 自己把 npf 启动起来，紧接着得到 `terminal_unverified`，而这台终端是批准过的）：节点收到 welcome 就在线、带着账户（状态的 `online` 为 true，命令随即进来），而 `hooks.on_login` 要等第一次 NAT 探测（回环上约 20 毫秒；实网上探测有三个阶段，各要一个到探测服务器的 UDP 往返，NAT 有过滤时第三阶段再等 600 毫秒：通常 0.1 到 1 秒；探测服务器不应答——UDP 被挡、只有 TCP 的代理——时一轮 2.2 秒、立即再量一轮，共约 4.4 秒，就是上一条说的 4 秒）。原来会话状态在 `on_login` 里才采纳：这一段里 `node.approved` 还是启动时的 0，`npf_user_approved` 答“没有批准”，`npf_peer_create`、`npf_mod_need_approved` 把命令拒掉（2026-11-24 那次只改了显示）。现在节点在 welcome 里先调 `on_welcome`（`npf_node.on_welcome`，在 `node_nat_login` 之前），引擎在其中采纳会话状态（`npf_user_sync`、`npf_login_word`、`npf_login_online`：账户的那一部分，都只读写本机状态与发平台请求；2026-12-06：`npf_login_word` 里调模块的 `session` 钩子，账户模块在其中判定、交凭据）；**会发起会话的**仍在 `on_login`、在第一份 NAT 画像之后：被叫与对端的登录处理、模块的 `login` 钩子，以及 welcome 的会话状态使终端成为“已批准”时 `standing()` 本来要做的两件事（模块的 `account` 钩子、重试等着批准的对端；`npf_t.login_due` 记着，`on_login` 里做），所以平台映射的对端仍然在有了候选地址之后才呼叫。`npf_acct_sess.taken` 去掉：会话状态没有“到了还没判”的时候。
- **“批准与否还不知道”没有了**（2026-12-06；2026-11-28 加的这一种状态是会话的 `kgen` 比本机认的高、用来验 `tcert` 的继任声明正在取）：没有继任声明，同一个信任版本里账户密钥不换，也就没有要等平台一次应答才知道的时候。有会话时 `npf_user_approved` 只有 0 和 1，状态的 `approved` 是布尔，事件 `account` / `online` 的 `approved` 只在有会话时出现、是布尔；-1 与状态的 null 只表示没有会话（或启动后还没有会话、本机也没有这个账户的记录）。呼叫用的凭证（`grant_get` 的、平台在 `call` 里签的）的代比会话状态的新时，库用 `account_get` 重读会话状态。

**注册**

```c
#include "npf/module.h"

extern const npf_module acme_module;               /* acme.c */

int main(void)
{
    if (npf_register_module(&acme_module) != 0)    /* 在创建实例之前 */
        return 1;
    /* ... npf_options_init、npf_create、npf_start，同第 3 节 ... */
}
```

- 实例在 `npf_create` 时取当时已注册的全部模块，按注册的顺序调用；之后再注册的模块只对之后创建的实例生效，所以通常在程序启动时、创建任何实例之前注册；
- 最多 12 个模块（`NPF_MOD_MAX`，2026-12-06 由 8 提到 12）；可以在任何线程调用。以下情况返回 -1：`NULL`、没有名字、重复注册、某条命令没有 `run`，名字与已注册的模块相同，命令与库自己的命令或其他模块的命令同名，配置键与库的配置键或其他模块的配置键相同。所以模块不能覆盖库的命令和配置；
- 创建实例时按顺序调用各模块的 `create`；某个模块失败时实例创建失败，失败的模块自己清理已分配的资源，库只对排在它前面、已经创建成功的模块调用 `end` / `destroy`，按相反顺序销毁；
- 注册表在进程内保存模块指针，没有注销接口。模块结构体及其引用的命令表、键名等应在进程运行期间一直有效，通常定义为静态常量；
- 没有注册任何模块时，库只有自己的命令和配置键：程序自己的键（npf 的 `control`、`log`、`pidfile`……）由程序的模块声明，库不认得。

**编写模块**

```c
/* acme.c */
#include <stdio.h>
#include <stdlib.h>
#include "npf/module.h"                 /* 模块的接口：实例 struct npf、钩子、库为模块做的事 */

extern const npf_module acme_module;
typedef struct acme { int hellos; } acme;

static int acme_create(npf_t *n, char *err, size_t errcap)
{
    acme *a = calloc(1, sizeof *a);
    if (!a) { snprintf(err, errcap, "acme: no memory"); return -1; }   /* 实例创建失败 */
    npf_mod_set_state(n, &acme_module, a);                             /* 每个实例一份状态 */
    return 0;
}
static void acme_destroy(npf_t *n) { free(npf_mod_state(n, &acme_module)); }

static int hello(npf_t *n, int argc, char **argv, npf_text_cb cb, void *user, npf_out *o)
{
    acme *a = npf_mod_state(n, &acme_module);
    (void)argc, (void)argv, (void)cb, (void)user;
    npf_out_printf(o, "hello %d\n", ++a->hellos);
    return 0;                           /* 退出码；-1 表示稍后经 cb 应答 */
}

static void on_login(npf_t *n) { npf_log("acme: online as %llu", (unsigned long long)n->number); }

static void status(npf_t *n, npf_out *o)                   /* 状态 JSON 里的 "acme" */
{
    acme *a = npf_mod_state(n, &acme_module);
    npf_out_jkey(o, "acme");                                /* 逗号由 npf_out 自己写 */
    npf_out_jobj(o);                                        /* npf/json.h：jobj / jarr / jend、k* 成员 */
    npf_out_kint(o, "hellos", a->hellos);
    npf_out_jend(o);
}

static const npf_mod_cmd cmds[] = {{"hello", hello}, {NULL, NULL}};
static const npf_key keys[] = {                             /* 与库自己的键同一种表（npf/conf.h） */
    NPF_KEY_E("acme_mode", NPF_K_LIVE, "off", "on|off"),    /* npf_config_set 即时生效 */
    NPF_KEY_S("acme_dir", NPF_K_FILE | NPF_K_PATH),         /* 只能来自 npf.conf，相对它的目录 */
    NPF_KEY_END,
};

const npf_module acme_module = {.name = "acme", .create = acme_create, .destroy = acme_destroy,
                                .login = on_login, .cmds = cmds, .status_json = status, .keys = keys};
```

**构建**

以下示例假定应用目录中有 `main.c`、`acme/acme.c` 和 libnpf 源码目录 `libnpf`。父项目需要提供编译选项函数和功能开关；当前不能只写 `add_subdirectory(libnpf)`。应用的 `CMakeLists.txt` 可写为：

```cmake
cmake_minimum_required(VERSION 3.16)
project(acme VERSION 1.0.0 LANGUAGES C)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)

set(npf_VERSION ${PROJECT_VERSION})
set(NPF_HAS_PEERS ON)
set(NPF_BUILD_TESTS OFF)
set(NPF_BUILD_LIB OFF)                                 # 只链接内部静态目标
include(libnpf/cmake/NpfOptions.cmake)
add_subdirectory(libnpf)
add_executable(acme-app main.c acme/acme.c)
target_link_libraries(acme-app PRIVATE npf_common)
```

在这个应用目录执行 `cmake -S . -B build` 和 `cmake --build build --parallel`。`npf_VERSION` 决定源码集成后的版本字符串，这里使用应用版本。

模块只包含 `include/npf/module.h`（和它要用到的 `include/npf/` 下各部分的头文件：节点、对端、local.json……），`src/api` 不在模块的头文件路径上；所以链接源码构建目标 `npf_common`。`module.h` 里有实例 `struct npf`：模块只读写它前面的成员（配置、身份、节点、对端、事件循环）；其中的额度（`budget`，托管客户端的隧道可花的字节）不直接写成员：`npf_mod_budget` 启用，之后用 `npf/tunnel.h` 的 `npf_budget_grant` / `drop` / `left` / `spent` / `watch`，`src/api's own from here on` 之后的是库自己的。安装后的库只提供 `npf.h` 中的公开接口，不能用于这个模块示例。内部接口没有独立的稳定 ABI 保证；升级 libnpf 后应核对内部接口变化并重新编译模块。

**钩子与扩展点**

- 钩子均可选。`create` 在 `npf_create` 的调用线程上、恢复保存的对端之前执行；正常销毁时，`destroy` 在 `npf_destroy` 的调用线程上执行。创建失败的清理在创建线程执行；从未运行的实例销毁前会调用 `end(2)`。`end` 按注册顺序执行，`destroy` 按相反顺序执行；
- 运行中的业务钩子在实例线程执行，包括 `begin`、分步结束的 `end`、登录、平台事件、账户与会话状态等。启动前调用命令、查询或设置，也可能在调用线程触发对应钩子，不能假定所有钩子都在后台线程执行；
- 对端钩子覆盖连接、结束、转发变化（`peer_up`、`peer_done`、`peer_fwd`），平台公网映射的连接（`peer_opened`、`peer_conn`、`peer_refused`），以及删除（`peer_removing`、`peer_removed`）。`peer_removing` 返回 1 表示模块将重新打开对端；模块自己删对端时调用 `npf_mods_peer_remove`，它在删除前后调这两个钩子；`sig_busy` 返回非零可在模块仍有业务时保持信令连接；
- 本地记录变更可触发 `nick_set` 和 `fwds_saved`，分别通知备注和保存的转发列表变化。这些钩子不代表磁盘写入成功；调用方仍要检查保存结果；
- `session` 与 `save`（2026-12-06）：`session` 在账户的会话状态或本机登录着的账户变了时调，`save(n, now)` 问模块自己的文件上一次是否没写成（`now` 为 1 时现在写，`npf_save`；库把它算进 `NPF_ESAVE`）；两个都是第 12 节账户接缝的一部分，`account` 钩子照旧（会话开始或本终端被批准为 1，结束为 0）；
- 模块命令通过 `npf_command` 调用。模块还可提供状态 JSON 的键和配置键（状态的文字由程序自己的命令给出，库里没有）。配置键是与库自己的键同一种表（`npf_key`：类型、范围或取值、缺省、标志 `NPF_K_FILE` / `LIVE` / `SECRET` / `PATH` / `MULTI`），库按表检查每个来源（npf.conf、`overrides`、local.json、`npf_config_set`）、拒绝只能来自 npf.conf 的键、隐藏秘密、把 `LIVE` 的列在 `npf_config_json` 里；`npf_key_find` 认得已注册模块的键，所以程序在读 npf.conf 之前注册模块（`npf_conf_load` 才知道哪些键是路径）。`conf_set` 在支持即时更新的配置（库的 `log_level`、`peer_idle`，模块自己的 `LIVE` 键）生效后调用；
- 模块发给平台的请求（`npf_node_request`）与会话的控制请求（`npf_call_ctl_request`）的应答回调拿到解析好的信封 `npf_env`（`status`、`error`、`message`，`data` 是 `j` 里数据对象的位置），没有应答（连接或会话断了）时为 `NULL`；
- 一种新的转发：在 `create` 钩子里用 `npf_peers_add_kind` 登记一个 `npf_fwd_kind`（大写字母，以及解析、检查、建立、撤销的回调），用 `npf_peer_forward_add_kind` 加到对端上，库像本地转发一样保存、重试、随对端删除；`npf_peers_fwd_call` 给出这条转发所在的会话；
- 模块可以在 local.json 的设备记录里保存自己的键（`npf_local_ext` / `npf_local_ext_set`，键最长 `NPF_LOCAL_EXT_KEY` 即 47 字节，更长的被拒），库原样保留；
- 状态 JSON 里模块的字段和库的字段在同一个对象里，模块应使用带自己前缀的键名，避免与库现有或以后的字段重名；
- 模块的状态字段变了要调 `npf_touch(n)`（`module.h`）：库据此发事件 `changed`（第 10 节）。它只挂一个零延时的定时器，一轮循环里调多少次都只发一次，可以放在改状态的那个函数里而不必判断值是否真的变了。库自己在汇合点上调它：发出任何事件时、节点的钩子（上线、下线、网络、NAT、信令连接、会话状态与路径、对端的资源、账户与终端）、对端与转发的状态、`local.json` 与被叫状态（配对、所有者、分享码）的保存、`set`、发布的资源、运行结束的开始。自己在变的数（时钟、流量计数）不调；
- 资源（`include/npf/resources.h`，`npf_res`）：npf 的模块读写资源列表（`npf_res_from_line`、`npf_res_obj`、`npf_res_text`、`npf_res_find`、`npf_res_json`）。**谁能用哪个资源只在一处决定**：`npf_res_access(n, c, name, &out)`（`src/api/publish.c`）回答"本机接受的会话 `c` 能不能用资源 `name`，得到哪些功能"：0 时 `out` 是这个会话看到的那份资源（`out.caps` 是授予它的功能），`NPF_ENOENT` 是没有这个资源，`NPF_EUNAVAIL` 是它不能用。规则（security.md 8.6"成员能用的"）：管理员的会话与没有角色的会话（账户授权、直连、托管客户端）得到全部资源和全部功能；成员（分享码配对的 IK、PAKE 会话；配对记录损坏的安全模式下也按成员算）得到 `access` 不是 `admin`、又在它的范围里的资源：范围是它的成员记录的，加上这次会话自己的（只限当次会话的码记在会话上，`npf_call_grant`），任一个是"全部"就是全部；`app` 项另外要服务类型相同；功能是各项给的 `can` 与资源的 `caps` 的交集，再取并集（不写 `can` 是全部），`out.can` 置位表示 `out.caps` 是授予的功能。范围变小（资源删除或改为只给管理员、少了功能、管理员改小了范围）由 `pub_recheck` 发现：每个成员会话记着上次能用的（名字与功能），能用的变少就结束它（`revoked`），`up` 的变化不算。发给主叫的 `resources` 事件、会话自己的目标策略（子链路、UDP 转发与 `-R` 端口：节点的钩子 `session_policy` 在传输建立、会话 `established` 与资源变化时向它要，不能用全部资源的会话有一份自己的策略，`npf_call_policy_update`）都问它；服务请求也只问这一个函数；
- JSON 的读与写都在 `include/npf/json.h`（`src/proto/json.c`）：读是严格的 token 式解析（`npf_json_parse`，自己的大 JSON 如 local.json、状态用 `npf_json_parse_big`，token 在堆上），写在 `npf_out`（`include/npf/out.h`，通用的可增长文字缓冲）上：`npf_out_jobj` / `jarr` / `jend` 开合容器，`npf_out_kstr` / `kint` / `kbool` / `kb64` 写成员、`jstr` / `jint` 等写数组项，逗号与转义（键也转义）由它负责；模块发给平台的消息（`npf_node_send`、`npf_node_request` 的 `data`）也这样写，`w.failed` 为真时不发，用完 `npf_out_free`。`max` 限定总长（库的信封是 `NPF_JSON_MAX_SIZE`，会话的控制消息 `NPF_CTRL_JSON_MAX` 即 65535 字节，`npf_json_parse_max` 读它），`secret` 让含口令的文字在增长与释放时擦除；
- `tests/api/test_module.c` 是一个完整的例子：注册（重复、冲突、上限）、命令、配置键的检查、即时生效与只能来自 npf.conf 的键、`conf_set`、状态字段、销毁、创建失败时的清理，以及注册之前创建的实例。

## 13. 日志与排查

- 每条日志格式为“日期 时间.毫秒 级别 消息”。有 `log` 回调时交给回调，否则写到 stderr；`npf_log_json` 给出最近的日志（`NPF_OPT_NO_LOG_RING` 可以关掉）。日志回调在产生日志的线程执行，创建和销毁阶段也可能调用；建议只做日志收集，避免在其中改变实例生命周期。业务回调的 API 调用规则见第 8 节；
- 连不上时先看状态 JSON 的 `online`、`nat` 和对端的状态；会话的 `path` 说明走的是直连还是中转；
- 测试开关：以 `NPF_TEST_`、`NPF_NO_` 开头的环境变量（`include/npf/testhooks.h` 一行一个，architecture.md 第 6 节）只给集成测试用，发布构建里也有。库只从进程自己的环境读、每个实例创建时读一次，有一个打开时记一行 `WARN test switches on: ...`；产品里不要设它们，看到这行说明进程的环境里有测试开关；
- 在 `p2p` 模式下检测到 VPN 占用默认路由时，库会尝试让 UDP 套接字和信令连接使用物理网卡。是否成功取决于平台支持、可用网卡和绑定权限，不能保证绕过 VPN；网络变化后调用 `npf_network_changed` 让库立即重新检查。绕不绕、绕到哪块网卡在 socket 打开时决定；库每 10 秒（和每次网络检查时）再看一次，VPN 出现、消失或底下换了网卡时重开 UDP 主 socket（2026-12-04：ouLink 启动时 Clash 关着、之后打开，主 socket 就进了 Clash，它的代理不带 UDP，这台电脑 16 小时没有 UDP，也不报错）。

## 14. 限制与后续

- 当前安装规则只在满足第 2 节条件的 Linux 构建中生成合并并隐藏内部符号的 `libnpf.a`。其他平台可使用共享库，或自行集成静态目标；自行静态链接时需处理与应用自带的 mbedTLS 等库的符号冲突；
