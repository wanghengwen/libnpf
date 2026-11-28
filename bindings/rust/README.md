# libnpf 的 Rust 绑定

| crate | 内容 |
| --- | --- |
| `npf-sys` | `npf.h`（`NPF_API_VERSION` 2）的原始声明，手写，随 `npf.h` 一起改；`build.rs` 构建或链接 libnpf |
| `npf` | 安全接口：`Npf` 实例、`Handler` 回调 trait、类型化的编号（`PeerId`、`SessionId`、`MediaId`、`RowId` ...）、`Error`。`Npf::new` 拒绝 `npf_api_version()` 不是 2 的库 |
| `abi-check` | 不属于上面的 workspace（不发布）：用 bindgen 核对 `npf-sys` 的声明，见“检查” |

`npf` 覆盖 `npf.h` 的全部函数（`npf_*_opt_init_size` 由各选项类型的 `new` 代替），包括按行号管理配对（`pairing_list`、`pairing_remove`、`pairing_set_label` / `_scope` / `_until`）、分享码（`share_new(&ShareOpt, done)`、`share_list`、`share_del`）、资源（`resource_put` / `_remove` / `_list`、`resource_grants_narrow`、`resource_grants_drop`）、`status_json_redacted`、应用数据（`app_data_get` / `_set`）、账户与终端（`request`、`terminal_code`、`terminal_approve`、`terminal_transfer`、`primary_recover` / `_list` / `_commit` / `_cancel`、`recovery_ack`）。只有 `npf-sys` 里有的：节点与转发的 `ctx`（`NPF_PEER_OPT_CTX`、`NPF_FWD_OPT_CTX` 与 `npf_peer_info.ctx`、`npf_forward_info.ctx`：应用自己的指针，安全接口里用编号对应自己的数据）。

## 构建

```sh
cd bindings/rust
cargo test
```

默认用 CMake 从本仓库源码构建 libnpf（Release，不带测试和示例）。Linux 上链接静态的 `libnpf.a`：只有 npf.h 的函数是全局符号，内置的 AnLiu、Monocypher、mbedTLS 不会和程序里的其他副本冲突。其他系统上链接共享库。

| 环境变量 | 作用 |
| --- | --- |
| `NPF_LIB_DIR` | 链接已经构建好的库（`NPF_INCLUDE_DIR` 默认 `$NPF_LIB_DIR/../include`） |
| `NPF_LINK` | `static` 或 `dylib`；`none`：不构建也不链接库，只要 `npf.h`（只比较声明的检查用） |
| `NPF_SRC_DIR` | libnpf 源码的位置（默认本仓库） |
| `NPF_CMAKE_ARGS` | 给 CMake 的其他选项，如 `-DNPF_PEERS=OFF -DNPF_USE_OPENSSL=ON` |
| `NPF_OPENSSL` | OpenSSL 版的静态库之后怎么链接 OpenSSL：`dylib`、`static`（`libssl.a`、`libcrypto.a`）、`no`（程序自己链接），见下 |
| `NPF_OPENSSL_LIB_DIR` | OpenSSL 的库所在目录（不在链接器的默认路径上时） |

OpenSSL 版的 libnpf（`-DNPF_USE_OPENSSL=ON`）：静态的 `libnpf.a` 里没有 OpenSSL，`build.rs` 在它之后链接 `libssl`、`libcrypto`（2026-11-28 之前漏了这一步，链接时报 `EVP_*` 未定义）。是不是 OpenSSL 版由库旁边的 `npf.pc`（构建目录里的，或安装后的 `pkgconfig/npf.pc`）的 `Requires.private: openssl` 判断，从源码构建时也是这样；库目录里没有 `npf.pc` 时用 `NPF_OPENSSL` 说明。默认链接共享的 OpenSSL，`NPF_OPENSSL=static` 链接静态的。链接共享的 libnpf 时它自己带着对 OpenSSL 的依赖，不需要这些。支持的组合（x86_64 Linux 上验证过的）：默认后端（内置 mbedTLS）的静态库；OpenSSL 版的静态库 + 共享的 OpenSSL；OpenSSL 版的静态库 + 静态的 OpenSSL（`NPF_OPENSSL=static NPF_OPENSSL_LIB_DIR=...`）。

## 检查

手写的声明靠两项检查跟住 `npf.h`。改了 `npf.h` 就在同一个提交里改 `npf-sys`（和 `csrc/layout.c`、`tests/layout.rs`），发布前两项都要通过：

```sh
bindings/rust/check.sh layout    # 结构体的大小与每个字段的偏移，对照 C 编译器
bindings/rust/check.sh abi       # 函数签名、结构体字段、回调类型、常量，对照 bindgen 读出的 npf.h
```

- `layout`（`npf-sys/tests/layout.rs`）：`csrc/layout.c` 用 C 编译器对 `npf.h` 算出每个结构体的 `sizeof` 和每个字段的 `offsetof`，测试按同样的顺序用 Rust 的声明再算一遍，逐项比较。Rust 一侧的表漏了字段编译不过。只看得见布局：藏在填充里的新字段（大小不变）、函数的参数它发现不了，那是第二项的事；
- `abi`（`abi-check`，一个单独的程序）：bindgen 从 `npf.h` 生成声明，与 `npf-sys/src/lib.rs` 逐项对照：每个函数的参数个数、各参数与返回值的类型；每个结构体的字段名、顺序、类型（数组长度按常量算出来比）；回调类型；每个常量的值。两边互查：`npf.h` 有而 `npf-sys` 没有、`npf-sys` 有而 `npf.h` 没有都算不一致。还核对 `csrc/layout.c` 按顺序列全了每个结构体和字段、`src/api/npf.def` 列全了每个函数。不一致时逐条列出两边的写法，退出码 1。参数依次是 `npf.h`、`lib.rs`、`layout.c`、`npf.def` 的路径，默认本仓库的。

两项都不链接 libnpf、不用网络（`cargo --offline`），所以 ctest 在每个构建目录里都跑它们（`rust_layout`、`rust_abi`，`tests/CMakeLists.txt`）。跑不了时退出码 77，ctest 记为跳过而不是失败：没有 cargo；cargo 的本地缓存（`~/.cargo/registry`）里没有所需的 crate（`cmake`、`cc`，`abi` 还要 `bindgen`、`syn`、`quote` 及其依赖：联网执行一次 `cargo fetch` 即可，`abi-check` 目录里再执行一次）；`abi` 还需要 libclang（Debian / Ubuntu 的 `libclang-dev`，或 `LIBCLANG_PATH`）。发布前要确认这两项是通过而不是跳过。

两个 crate 的 `rust-version` 是 1.75（1.75 上构建并跑通了 `npf` 的测试）；`npf-sys` 的布局测试用 `core::mem::offset_of!`，要 1.77 以上，`abi-check` 按 bindgen 的要求用当前的稳定版。

## 平台

2026-11-04 在下面这些平台上跑通了 `cargo test`（布局校验 + 两个直连实例互传应用数据和媒体帧）。2026-11-28 更新到 ABI 2 之后只在 x86_64-unknown-linux-gnu 上重跑过（默认后端与 OpenSSL 版，另加 AddressSanitizer），其余各行还没有重跑：

| 目标 | 怎么构建和运行 | 链接方式 |
| --- | --- | --- |
| x86_64-unknown-linux-gnu | 本机 | 静态 `libnpf.a` |
| aarch64-unknown-linux-gnu | WSL 交叉编译（`aarch64-linux-gnu-gcc`），qemu-aarch64 运行 | 静态 `libnpf.a` |
| x86_64-pc-windows-msvc | Windows 上的 cargo，在 VS 18 BuildTools 的 vcvars64 环境里 | `npf.dll` |
| x86_64-pc-windows-gnu | WSL 交叉编译（MinGW-w64），在 Windows 上运行 | `libnpf.dll` |
| x86_64-linux-android | Windows 上的 cargo + NDK 29（`CMAKE_GENERATOR=Ninja`、`CMAKE_TOOLCHAIN_FILE`、`NPF_CMAKE_ARGS=-DANDROID_ABI=x86_64 -DANDROID_PLATFORM=android-26`），模拟器上运行 | `libnpf.so` |
| aarch64-linux-android | 同上（`ANDROID_ABI=arm64-v8a`），真机上运行 | `libnpf.so` |

macOS、iOS 还没测。

发布程序时：Windows 上把 `npf.dll`（MinGW 是 `libnpf.dll`）放在程序旁边；Android 上把 `libnpf.so` 和应用自己的 `.so` 一起打进 APK（`jniLibs/<abi>/`）。

## 用法

```rust
use npf::*;

struct App;
impl Handler for App {
    // 设备上：发布 app 资源 "camera"（Instance::resource_put），主叫请求时接受，
    // 再为这次服务开视频流
    fn service_request(&self, npf: &Instance, s: SessionId, svc: ServiceId, _: &ServiceRequest<'_>) {
        if npf.service_answer(svc, true, None, &[]).is_ok() {
            let mut o = MediaOpt::new(svc, 1);     // 视频：迟到丢帧，丢帧后等关键帧
            o.drop_until_key = true;
            o.rcv_drop_until_key = true;
            let _video = npf.media_open(s, &o);
        }
    }
    fn data(&self, npf: &Instance, s: SessionId, data: &[u8]) {
        let _ = npf.session_send(s, data);         // 可靠、有序
    }
    // 主叫上：npf.service_open(s, "camera", None, None, |r| ...) 之后收流
    fn media_open(&self, _: &Instance, _: SessionId, _: ServiceId, _: MediaId, tag: i32) -> bool {
        tag == 1
    }
    fn media_frame(&self, _: &Instance, m: MediaId, frame: &[u8], fi: FrameInfo) {
        // fi.key、fi.lost_before：解码器据此决定是否请求关键帧
    }
}

let npf = Npf::new(&Options::direct("/var/lib/app", Some(("0.0.0.0", 9000)), psk), App)?;
npf.start()?;
// 编码线程：npf.media_send(video, &frame, key)?; 码率跟着 npf.media_stats(video)?.target_rate 调整
```

要点：

- 回调在实例自己的线程上执行，一次一个，要尽快返回。回调里拿到的 `&Instance` 可以调用全部接口。
- `Npf` 被丢弃时停止并释放实例（`npf_destroy`），之后才释放 `Handler`。在哪里丢弃都可以，包括它自己的回调里、共享运行时（`Runtime`）的线程上：这些地方 libnpf 拒绝销毁（`npf_destroy` 返回 `NPF_ESTATE`，以它的判断为准），绑定就把实例交给一个专门的线程（`npf-reaper`，进程里一个，第一次用到时启动），等回调返回后在那里销毁，销毁完成后才释放 `Handler` 和对 `Runtime` 的引用。所以回调返回之前手里的 `&Instance` 一直有效（销毁开始后它的调用返回 `ErrorKind::State`），`Handler` 的 `Drop` 可能在那个线程上执行。进程退出时还在等销毁的实例原样留着，和任何还在运行的实例一样。
- 回调里的 panic 在 C 边界被截住，不会跨过 C 的栈展开：`Handler` 的每个方法，以及 `command`、`request`、`share_new`、`service_open`、`terminal_code` 等的闭包；打印一行，回调按默认值返回。
- 一次性的闭包（`service_open`、`request`、`share_new` 的 `done` 等）在回调到来时执行并释放；实例先被销毁、回调没有来的，不执行也不释放。
- 通道与媒体流都属于一次服务（libnpf.md 第 11 节）：主叫 `service_open` 请求对方的 `app` 资源，`done` 在实例线程上得到 `ServiceAnswer`（主通道、留给它的 `slots`）或错误（`Forbidden`、`Version`、`Refused`、`Timeout` 等）；被叫在 `Handler::service_request` 里 `service_answer`。关掉主通道就结束服务。
- `NPF_ESAVE`（已生效，但 `local.json` / `state.json` 没写成）返回 `Ok`；`NodeInfo::unsaved` 和 `Instance::save` 用来查看和重写。例外是撤销权限的 `resource_grants_narrow`、`resource_grants_drop` 和 `share_new` 的结果：没存下就是 `ErrorKind::Failed`，什么都没有变（授权照旧，分享码没有生效）。
- 配对按行号（`RowId`，`pairing_list` 给出）管理，不再按公钥：同一个账户的几个终端各是一行。
- `media_send` 从其他线程调用时只是入队，不等待；队列满时返回 `ErrorKind::Busy`。
- `channel_send` 与其他接口一样等实例线程排好队（不等网络）；通道里未确认的字节达到 `CHANNEL_BUFFER` 时返回 `ErrorKind::Busy`，之后 `Handler::channel_writable` 通知可以再发。
