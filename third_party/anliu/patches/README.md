# libnpf 对 AnLiu 副本的补丁

libnpf 不修改 AnLiu 的公开仓库（[github.com/wanghengwen/AnLiu](https://github.com/wanghengwen/AnLiu)）；需要的改动以补丁放在这里，`scripts/anliu-update.sh` 复制上游文件后按文件名顺序应用（`patch -p1`，在副本目录内，路径写成 `a/anliu.c`、`b/anliu.c`）。

- 文件名 `NNNN-简述.patch`，开头写明原因、对应的问题（如路线图 3.2 的 A3）与验证方法；
- 上游合入了同样的修改后删除对应补丁；
- 补丁不能应用时脚本停止，现有副本保持不变，修正或删除补丁后再运行。

当前补丁：

- `0001-sender-frame-wait`（2026-12-03）：发送端每帧在发送队列里等了多久（`anl_stream_stats` 的 `frames_out`、`wait_out_ms`，累计）。ouDesk 的视频 QoS 经 npf 用 AnLiu 的帧传输时间判断延迟：接收端的帧时延从首个分片发出算起，不含帧在发送队列里的等待，而在比视频慢的路径上延迟主要在那里（2026-12-03 中转会话，三分之一到一半的帧在发送端过期）。
- `0002-video-frame-aging`（2026-12-04）：视频流（`drop_until_key`）的非关键帧只在“换一个关键帧更省”时才放弃。上游按帧交给 AnLiu 的时间算 `max_age_ms`，不管帧在哪里；在往返 390 ms、丢包 15% 的中转路径上（2026-12-03），排在慢关键帧后面的帧没发就过期，丢包的帧来不及重传一次就被放弃，每次都连带丢掉 GOP 的后半段（发送端每分钟丢 133–583 帧）。补丁：等待中的帧不按时间过期（新关键帧替换它们；等了超过 `max_age_ms` 且字节数不少于上一个关键帧时整批切掉，并拒收到下一个关键帧）；发过一次的帧不看时间重传一次，之后 `max_age_ms` 从该帧首次发送算起。同一路径上发送端丢帧降到每分钟 0–20 帧。上游单元测试里按旧规则写的 5 项检查不再成立（`priority_key.c` 116、118、132、151、198），补丁开头有说明。

以前的补丁：

- `0001-keep-started-frames`（2026-11-16）已由上游 074bee5 合入（改为只保留关键帧：保留全部已开始发送的帧会在容量不足、有丢包时反复重传，被限速器检测误判为限速，上游 `test_fec_capacity_recovery` 失败）。接收端的 `rcv_deadline_ms = 0` 仍由 libnpf 设置（`src/stream/media.c`，测试 `tests/unit/test_anliu_audit.c` 的 `no_deadline`）。
（`0001-atomic-send-and-input-length` 已由上游 6986761 合入，2026-10-25，编号从 0001 重新开始。）
