# libnpf 对 AnLiu 副本的补丁

libnpf 不修改 AnLiu 的公开仓库（[github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu)）；需要的改动以补丁放在这里，`scripts/anliu-update.sh` 复制上游文件后按文件名顺序应用（`patch -p1`，在副本目录内，路径写成 `a/anliu.c`、`b/anliu.c`）。

- 文件名 `NNNN-简述.patch`，开头写明原因、对应的问题（如路线图 3.2 的 A3）与验证方法；
- 上游合入了同样的修改后删除对应补丁；
- 补丁不能应用时脚本停止，现有副本保持不变，修正或删除补丁后再运行。

当前补丁（2026-12-06 起按主题合成 4 个；合并前的 12 个补丁各自的说明原文保留在对应补丁文件头的 History 部分）：

- `0001-video-frames`（原 0001、0002、0011）：视频流（`drop_until_key`）在发送端的帧处理。
  - 等待中的帧不按时间过期；发过一次的帧不看时间重传一次，之后 `max_age_ms` 从首次发送算起。等待超过 `max_age_ms` 且字节数不少于上一个关键帧时整批切掉，并拒收到下一个关键帧（往返 390 ms、丢包 15% 的中转路径上，发送端丢帧从每分钟 133–583 帧降到 0–20 帧）。
  - 超过窗口的帧（分片数多于 `rcv_wnd`）按丢帧处理，之后的非关键帧拒收到下一个关键帧，调用仍返回 `ANL_ETOOBIG`（AMF 编出 1.1 MB 的 P 帧时，手机停在旧画面）。
  - 统计：帧在发送队列里等了多久（`anl_stream_stats` 的 `frames_out`、`wait_out_ms`）。
  - 上游单元测试里按旧规则写的 5 项检查不再成立（`priority_key.c` 116、118、132、151、198）。
  - 测试 `waiting_frames`、`one_retransmission`、`oversized_frame`。
- `0002-repaired-datagrams`（原 0003，未改）：经中转逐跳补发修复的数据报比后发的晚到，不作往返样本；RTO 单独为它们多等实际多花的时间（`rx_late`）；突发的 ACK 间隔测量跳过乱序确认的分片。测试 `late_echo`、`burst_order`。
- `0003-target-rate`（原 0004、0006、0008、0010、0012）：稀疏、突发的发送源（静止桌面、网卡打盹的接收端、长往返有丢包的路径）下的目标速率。`rate_update` 拆成各管一条规则的几段（`rate_evidence`、`rate_queue_cut`、`rate_grow`、`rate_restore`、`rate_cap`），行为与合并前相同。规则：
  1. 送达量与一个往返之前的发送量比较（`rate_pay_sent`）。
  2. 应用发送不到目标的五分之四时目标不上涨。
  3. 自己造成的排队：按送达量减去排队占往返的比例降速，每步最多降一半。
  4. 有证据才算“排队是自己造成的”：发送端积压；连续多轮有负载且排队，持续 500 ms 以上；连续两步送达跟不上且应用不空闲。没有证据时目标保持不变（2026-12-05 试验的 C 版，12-06 定为最终方案；A、B 两版和 `RATE_NOEV_MODE` 已删除）。原 0006 的“打盹保持”分支被这条覆盖，已删除：打盹接收端的仿真里（9 个场景、2 个种子，旧分支生效 1310 步）两者没有一次不一致。
  5. 按送达量封顶同样要连续两步送达跟不上。
  6. 卡顿（或封顶）之前的目标保留 30 秒，卡顿结束后每步翻倍回到原值；什么都没送达的步不计入这 30 秒；回升后 10 秒内不再记录。
  7. 发出和送达都不到 BBR 最小窗口的速率样本不进带宽过滤器；排队后面这样的应用受限样本不算测到了瓶颈。
  - 上游单元测试 `rate_misc.c` 77、154、161、166 四项按旧的单步取值写，不再成立。
  - 测试 `quiet_burst`、`standing_queue`、`dozing_receiver`、`wifi_jitter`、`stall_restore`、`outage_restore`、`queue_rounds`、`queue_evidence_cut`、`small_samples`。
- `0004-diagnostics`（原 0005、0007、0009，以及 0010 里的计数）：只加诊断，不改行为。`anl_stats` 增加：
  - `rate_steps`、`rate_why[]`：目标速率的决策步数，以及带每个 `ANL_RATE_*` 位的步数（目标由什么决定、依据了哪种证据）；
  - `drops[]`、`drop_n`：最近几次把目标降到原来 3/4 以下的决策步；
  - `est_*`：带宽估算的组成和压低它的原因；`low_*`：最近一个被过滤器采用、低于估算八分之一的样本。
  - libnpf 在发送媒体时每 10 秒写进日志（`src/stream/media.c` 的 `rate_log`）。
  - 合并时删除了 `dshort_*` 和 `anl_rate_drop.evidence`（信息已在 `drops[].why` 里）。

补丁由一个每个补丁一次提交的工作仓库生成；改动某一组时改对应的提交，再整体重新生成，保证按顺序应用后与 `anliu.c`、`anliu.h` 完全一致。

以前的补丁：

- `0001-keep-started-frames`（2026-11-16）已由上游 074bee5 合入（改为只保留关键帧：保留全部已开始发送的帧会在容量不足、有丢包时反复重传，被限速器检测误判为限速，上游 `test_fec_capacity_recovery` 失败）。接收端的 `rcv_deadline_ms = 0` 仍由 libnpf 设置（`src/stream/media.c`，测试 `tests/unit/test_anliu_audit.c` 的 `no_deadline`）。
（`0001-atomic-send-and-input-length` 已由上游 6986761 合入，2026-10-25，编号从 0001 重新开始。）
