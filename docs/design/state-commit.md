# 设备状态的提交点

2026-11-28。已实现：提交点本身（`tx_begin` / `tx_commit` / `tx_back`，快照是结构体的一份复制）、“收回”的收尾函数 `taken` 与每 5 秒的重试、A 组（纯收回的操作）、B 组（`op_revoke`）、C 组（配对的四条路径）。等待决定的：所有者由平台定下时怎么算（问题 2）、`npf_callee_member_set` 按方向分（问题 3）、改口令（问题 4），连带 D、E、F 三组。只涉及 `src/service/callee.c`、`include/npf/callee.h`（状态的字段排成连续的一段）和测试，不改 state.json 的格式。已定：口令配对在状态写不进时拒绝；`npf_resource_grants_narrow` / `_drop` 作为有名字的例外保留现在的约定；快照用结构体的复制；被拒之后 `unsaved` 退回修改之前的值；配对因写不进被拒时给主叫 `error`。

## 1. 要解决什么

设备的状态（配对名单、所有者、分享码、成员范围、撤销、口令）每次修改都要做同一串事：先读入命令行可能改过的文件、改内存、查文件放不放得下、保存、失败时怎么办、让会话复查、告诉平台名单变了、记日志。这一串在每个操作里手写：改之前 `npf_callee_save` 在 27 个函数里有 35 处调用（文件外还有 2 处），`npf_callee_changed` 14 处，容量检查 5 处，带回滚的只有 3 处（各写各的逆操作）。

2026-11-28 一天里评审和客户问题找出来的缺陷都出在这一串的某一步被漏掉或写错：

| 缺陷 | 漏的是哪一步 |
|---|---|
| 分享码没存上却报告成功 | 保存失败的处理 |
| 成员升管理员时放不下，旧行已删 | 回滚（逆操作写错了顺序） |
| 成员并入分享码时名字把状态撑过上限 | 容量检查的位置 |
| 取消配对、改口令、忘掉所有者不写日志 | 日志 |
| `NPF_ESAVE` 有两种含义，总表只写了一种 | 规则没有写在一处 |

## 2. 方案：两种修改，一个提交点

**给出去（`TX_GIVE`）**：要么存下要么没发生。给出去的授权若只在内存里，重启后就没了，对方却以为拿到了。

```c
npf_callee_refresh(d);                  /* 操作的第一行，照旧：读入外部改动 */
... 校验；其中“收回”的部分（到期、信任版本、计数清零）照常生效，各自收尾 ...
if (tx_begin(d, &t) < 0) 拒绝;          /* 留下现状 */
... 改内存 ...
if ((rc = tx_commit(d, &t)) < 0) 拒绝;  /* -1 放不下，-2 写不进：已经复原 */
... 提交之后才做的事：通知平台、让会话复查、日志 ...
```

**收回、记账（`TX_TAKE`）**：立刻生效，稍后保存。不能因为磁盘满就让被撤销的人继续用。它从不复原，所以**没有事务、没有快照**：改内存、记一行日志，然后调收尾函数：

```c
taken(d, T_ALL);    /* 存盘；存不上就留着 unsaved，每 5 秒与 npf_save 重试；然后通知 */
```

第二个参数是存盘之后告诉谁：`T_ALL`（`npf_callee_changed`：`paired_sync`、`key_sync`、问登录名、会话复查）、`T_KEYS`（只 `key_sync`）、`T_NONE`。返回 0（已写）或 -1（还没写），只有两处用它：本机接口返回 `NPF_ESAVE`，`op_revoke` 用它决定是否向平台确认。

| | `TX_GIVE` | `TX_TAKE` |
|---|---|---|
| 存下了 | 生效 | 生效 |
| 放不下（超过上限） | 复原，拒绝 | 生效，未保存（撤销、证书、口令能把状态顶过上限约 9 KB；放得下时存上） |
| 写盘失败 | 复原，拒绝：什么都没变 | 生效，未保存，每 5 秒与 `npf_save` 重试 |
| 安全模式 | 拒绝 | 拒绝（不读也不改） |

**事务的实现**（`callee.c` 里的静态函数）。`tx_begin` 把整个 `npf_callee` 复制一份到堆上，各行与各分享码的范围（`scope`）各复制一份；`tx_back` 释放现在的范围，把结构体里**状态的那一段**（`password` 到 `nkey_revokes`，`callee.h` 里连续的一段，含各行与所有者的登录名）整段拷回，`unsaved` 退回 `tx_begin` 时的值，快照的范围归还给状态；`tx_end` 释放并擦除快照（里面有口令和分享码的秘密）。逐位精确，复原不分配内存、不会失败，操作不必各写逆操作。`callee.h` 的约定：state.json 里有的字段（和随行的登录名）都放在这一段里，别的不放进来——为此把 `succ_asking`、`share_reqs`、`share_q`、`owner_reset_asked` 四个在途请求的字段挪到了这一段之后。

对着代码核出来的三条规矩：

1. `tx_begin` 不读入外部改动：那是操作的第一行。快照点在“给”的修改之前、在同一操作里“收回”的部分之后（否则复原会把已经生效的到期、计数清零也退回去），这时再读文件会让已经校验过的行号失效。
2. 修改内存之外的东西（通知平台 `share_del`、`lock_report`、改在途的请求、改会话自己的授权、安排复查）必须在提交之后：复原退不回它们。`share_at`（清掉失效的码并通知平台）因此只能出现在快照之前或提交之后；事务里要让码失效时只把它的次数置零或直接删掉，通知留到提交之后（`row_void`、`share_paired`）。
3. 复原之后，指向各行的指针仍然有效（行在数组里的位置不变），指向范围的指针失效（换成了快照里的那一份）。

第 1 步最初按草案把快照做成“写成 state.json 的文本再读回”，要补四处不恒等（读文件时会删的旧行、不在文件里的登录名、内存可以比文件上限大、记录格式不收的东西）。换成复制之后这四处补丁、`json.c` 里为它加的解析入口、`state_load` 的拆分都已撤掉，`state_load` 与改之前逐字相同。

### 2.1 握手里的修改（主叫发起）

R = 先 `npf_callee_refresh`；C = 之后 `npf_callee_changed`；K = 只 `key_sync`；L = 有日志。“现在”一栏：✔ 已按这一类实现，○ 未动。

| 函数（做什么） | R | 改之前：放不下 | 改之前：写不进 | 之后 | 现在 |
|---|---|---|---|---|---|
| `op_paired` 开头：口令对了，`fails`、`lock_secs` 清零 | R | 不查 | 生效，未存 | — | ✔ TAKE：清零处当场 `taken`（计数本来是零就不写）；配对被拒时清零仍然生效。原来路径上另外三处“顺手存一次”去掉了（没有东西要写） |
| `admin_paired`（口令配对：新管理员行；成员行换成新行，旧行的码与绑定声明随之作废） | 调用者 | 拒 `forbidden` | 生效，未存，对方不知道 | C L | ✔ GIVE：一次提交；写不进拒 `error`。旧行连带的东西在同一次提交里作废（`row_void`），对平台的通知在提交之后 |
| `share_row` + `share_paired`（码配对成员：行新建或并入；码 `uses`−1、`fails` 清零，用完删码并通知平台） | 调用者 | 拒 `forbidden` | 生效，未存 | C L | ✔ GIVE：行与扣掉的那一次是一次提交，被拒不扣次数；用完的码在这次提交里删掉，`share_del` 在提交之后发 |
| `share_paired`（所有者、管理员用码：只扣次数） | 调用者 | — | 生效，未存 | C L | ✔ TAKE |
| `assist_paired`（协助码、名单外的账户：扣次数，会话得到码内的范围） | 调用者 | — | 生效，未存 | L | ✔ TAKE：给出去的只是这一次会话，没有重启后会丢的东西 |
| `account_key`：所有者的公钥第一次填入 | R | 不查 | 生效，未存 | L | ✔ GIVE：自己的一次提交（这条路径上 `key_admit` 没有别的要给），放不下拒 `forbidden`，写不进拒 `error`，公钥不记 |
| `gen_seen`（账户的信任版本变新：删它的行，或清所有者） | 调用者 | — | 生效，未存 | C L | ✔ TAKE |
| `key_advance`、`succ_got`（账户公钥沿继任声明前进） | 调用者；`succ_got` 原来没有 | — | 生效，未存 | K L | ✔ TAKE（丢了下次呼叫再推）；`succ_got` 补上了 R |
| `op_pair_failed`（口令错：`fails`+1，满 5 次锁定并 `lock_report`；码错：它的 `fails`+1，满 5 次删码） | R | 不查 | 生效，未存 | L（握手里每次失败一行；锁定、删码各一行） | ✔ TAKE |
| `members_expire`（到期的成员删行；每次会话与每 5 秒） | 调用者 | — | 生效，未存 | C L | ✔ TAKE |
| `share_at`（过期、用完、错满、范围为空的码删掉并通知平台；自己不存盘） | — | — | — | — | 不是事务：读回时同样丢弃（见上第 2 条） |

`op_grant_check`、`op_authorized`、`op_password` 自己不改状态（只经上面的 `members_expire`、`gen_seen`、`key_advance`、`share_at`）。`key_admit` 自己也不再存盘：它调的 `admin_paired` / `share_paired` 各自提交或收尾，之后只定会话的来源并 C。

### 2.2 平台的通知与应答

| 函数（做什么） | R | 改之前：写不进 | 之后 | 现在 |
|---|---|---|---|---|
| `op_revoke`（按终端、按行、按账户撤销，连带它们发的码、所有者） | R | 生效，未存，返回 -1（不确认）；同一通知再来时再写 | C L，会话立刻结束 | ✔ TAKE：`taken` 的结果就是给平台的应答，存上才确认（与之前相同） |
| `op_bind_committed` → `bind_take`（声明还有效：账户成为所有者，公钥取它那一行的，行删除，无主的码删除） | R | 生效，未存 | C L | ○ 问题 2 |
| `npf_callee_owner_said`：`by_login` 的设备上平台说的所有者就是本机登录的账户（换所有者） | R | 生效，未存 | C L | ○ 问题 2 |
| `owner_refuse`（拒收平台说的所有者：记下 `owner_reset_pending` 与账户、操作号，发 `owner_reset`） | 调用者 | 生效，未存 | 调用者有警告 | ✔ TAKE |
| `npf_callee_owner_said`：平台说没有所有者 | R | 生效，未存 | C L | ✔ TAKE |
| 同上：同一个所有者、新的操作号 | R | 生效，未存 | L（新加） | ✔ TAKE。重置未应答时又登录把 `pending` 清零的那一处仍然自己不存盘（靠后面的分支；同一所有者、同一操作号时就没人存），随问题 2 一起处理 |
| `npf_callee_owner_key`（本机终端手里的所有者公钥：只进不退；终端未批准则清掉） | R | 生效，未存 | K L | ✔ TAKE（每次登录终端都会再给） |
| `owner_reset_done`、`owner_reset_ask`（平台答了，或没有可问的账户：`pending` 清零） | 前者 R | 生效，未存 | L（后者新加） | ✔ TAKE |
| `share_synced`（登录后平台不再认的码删掉） | 原来没有 | 生效，未存 | L | ✔ TAKE；补上了 R |
| `on_cert`（登录拿到的设备证书）；入网时 `engine_identity.c` 直接写字段再存盘 | R；后者没有 | 生效，未存 | 无（每次登录都有，不另记一行） | ✔ TAKE；入网那一处留给 F 组 |

### 2.3 管理员的操作（本机 npf.h 与命令行，远程 `admin_*`）

| 函数（做什么） | R | 改之前：放不下 | 改之前：写不进 | 之后 | 现在 |
|---|---|---|---|---|---|
| `npf_callee_password_set`（仅本机：新口令，计数与锁清零，`lock_report` 在存盘之前） | R | 不查 | 生效，未存，-2 | L | ○ 问题 4 |
| `npf_callee_unpair`（本机；远程 `admin_unpair`：删一行或全部，连带码与绑定声明） | R | — | 生效，未存，-2；远程答 ok | C L | ✔ TAKE（C 现在在存盘之后） |
| `npf_callee_owner_reset`（本机：忘掉所有者与码，记下要平台忘掉的账户并去问） | R | 不查 | 生效，未存，-2，这一次不问平台（5 秒后问） | C L | ✔ TAKE（同上） |
| `npf_callee_member_set`（本机；远程 `admin_member_set`、`admin_label`：范围、到期、名字） | R | 范围：拒 -4；名字与到期在检查之后才写，不查 | 生效，未存，-2；远程答 ok | C（在存盘之前）；库里无日志 | ○ 问题 3 |
| `scopes_change`（应用经 `npf_resource_grants_narrow` / `_drop`） | R | 拒 -2 | 拒 -2 | C；提交之后：空了的码删除（再存一次）、在途的码、会话自己的授权 | ✔ 事务（有名字的例外：收回，但约定是“没存上就什么都没变”）；提交之后的那几步留给 E 组 |
| `npf_callee_share_new` → `share_made`（平台给了定位符之后生成码） | R | 拒 -7 | 拒 -7 | 回调；失败时 `share_del` | ✔ GIVE；日志留给 E 组 |
| `npf_callee_share_del`（本机；远程；发码的会话已断时的收回） | R | — | 生效，未存，-2 | 通知平台；L（新加） | ✔ TAKE |
| `bind_approve`（远程管理员的会话：签绑定声明，记下 `pending_*`，600 秒） | R | 不查 | 生效，未存，证明照发 | admin 日志 | ○ D 组（GIVE：存不下就不发证明） |
| `npf_callee_fresh`（本机，安全模式的出口：全新的状态） | 调用者 | — | 内存里已离开安全模式，-2；重启又回到安全模式 | C（之前）L | ○ D 组（不用快照：写不进就留在安全模式） |

### 2.4 装入与重试（不是事务）

| 函数 | 做法 |
|---|---|
| `state_load`（启动、文件被别的进程改过） | 文件说了算；用了副本或去掉了旧行时自己存一次；重新装入后 C。没有动 |
| `state_watch`（每 5 秒） | 读入外部改动之后，`unsaved` 时再存一次（新加）。`npf_callee_save` 在连续失败期间只记一次“cannot write”，写上时记一次“written” |
| `save_run`（`npf_save`） | `unsaved` 时先 R 再存（没有动） |
| `cmd.c` 的 `hosted_trust` 设置 | 改字段后 C：设置不在 state.json 里 |

**合计**：36 处修改里已经按分类实现 29 处（GIVE 7：四种配对、所有者公钥、`scopes_change`、`share_made`；TAKE 22），待定 5 处（`bind_take`、`owner_said` 换所有者、`password_set`、`member_set`、`fresh`）加 `bind_approve`，不是事务 3 处。`callee.c` 里 `npf_callee_save(d)` 从 35 处到 11 处（提交点 2、重试 1、装入 1、未动的 7），`npf_callee_changed(d)` 从 14 处到 9 处。

### 2.5 清点时看到的缺陷

- 已纠正：`succ_got`、`share_synced` 存盘之前不读入外部改动（别的进程 5 秒内写的文件会被盖掉）；被拒绝并复原之后 `unsaved` 仍是 1；码用完时 `share_del` 在存盘之前就发给了平台（存不上而重启的话，本机还认这个码，平台已经不认）。
- 还在（随所在的组）：`npf_callee_member_set` 的名字与到期时间在容量检查之后才写（E）；远程的 `admin_member_set` / `admin_label` / `admin_unpair` / `admin_share_del` 在状态没存上（-2）时答 ok（E）；`owner_said` 里重置未应答时又登录的清零不存盘（D）；安全模式的检查靠上游（`op_paired` 无身份的路径、`op_pair_failed`、`npf_callee_share_del` 自己不查）。

## 3. 状态之外的字段

`tx_back` 只拷回 `password` 到 `nkey_revokes` 这一段和 `unsaved`；下表的字段它都不碰。重新装入（`state_load`）只写文件里有的字段。

| 字段 | 是什么 | 重新装入（`npf_callee_refresh`）时 | 复原（`tx_back`）时 |
|---|---|---|---|
| `paired[].login`、`owner_login` | 平台给的掩码登录名，不在文件里 | 各行的随行清掉，`npf_callee_changed` 再向平台问；所有者的不动 | 在状态那一段里：随行、随所有者一起回到 `tx_begin` 时的样子（复原不通知任何人，不会再问） |
| `share_reqs`、`share_q` | 在途的 `share_new`，各带所要的范围 | 不动；应答到时重新校验（所有者没换、会话还在、范围不空） | 不动；`scopes_change` 只在提交之后改它们 |
| `succ_asking`、`names_asked`、`owner_reset_asked` | 在途的请求 | 不动；应答到时按账户重新找记录 | 不动 |
| `shares[].by_call` | 只在生成中的码（`share_req`）里有 | 文件外，进名单前已清零 | 同左 |
| `state_mtime` … `state_settled`（文件的戳） | 上次读写时的时间、大小、内容哈希、inode | 取读到的文件 | 不动：被拒的修改没有写成文件（写入是先写临时文件再改名） |
| `state_loaded`、`damaged` | 读过一次；安全模式 | 由装入决定 | 不动；安全模式下不开事务 |
| `unsaved` | 生效了而没写进文件 | 不动 | 退回 `tx_begin` 时的值：之前有没写进的收回，它仍然等着写；没有，就没有东西等着写 |
| `alog_at`、`alog_n` | 远程管理日志的限速 | 不动 | 不动（退回去的话被拒的请求就不计数了） |
| `recheck`、`t_watch` | 待做的会话复查；5 秒的看护 | 不动（装入后会安排复查） | 不动：之前的收回安排的复查仍然要做；GIVE 在写盘之后才安排 |
| `state_path`、`number`、`seed`、`default_pw`、`hosted_trust`、`machine_peers`、`by_login`、`policy`、`ops`、`node`、`on_change` | 常量、设置、接线 | 不动 | 不动 |

## 4. 代价

测试里最大的状态：76 行（字节大半在三十多行最大的范围上），文本 524287 字节（上限）。常见的状态：20 行，3.7 KB。`sizeof(npf_callee)` 78 KB；范围在最大的状态里共 453 KB。

| 一次 | 满（512 KiB），-O2 | 满，ASan | 20 行，-O2 |
|---|---|---|---|
| `state_out`（存盘、容量检查各做一次） | 1.5 ms | 6.1 ms | 29 µs |
| `tx_begin`（复制结构体与各范围） | 0.07 ms | — | — |
| 对照：草案的“写成文本再读回” | 4.1 ms，临时 4.7 MB | 16 ms | 62 µs |

`tx_begin` 的 0.07 ms 是第 1 步时用同样的复制量（78 KB 加各范围）在原型上测的，换成现在的实现之后没有重测。事务期间多占 78 KB 加各范围的副本（满时 453 KB），提交或复原时归还。

多久发生一次：授权呼叫（`op_grant_check`，最热的路径）不改状态；一次配对在口令或码验过之后做 1 次 `tx_begin` 和 1 次存盘（之前是 1 到 2 次存盘；口令错过之后再对的那一次是 2 次：清零一次、配对一次）；错口令（`op_pair_failed`）是 TAKE，不做快照，仍是一次存盘，且 5 次即锁定。`tx_begin` 只出现在已经通过验证的人发起的操作里。

## 5. 对外行为的变化

已经做了的（各有测试，见第 6 节）：

1. **口令配对、分享码配对在状态写不进时被拒绝**，主叫得到 `call_end{error}`（放不下仍是 `forbidden`）；之前是内存里生效、重启后丢失。被拒的分享码配对不扣次数、码不删、不通知平台。所有者第一次配对时记下的账户公钥同样：写进了才记。
2. **收回的修改没写进时每 5 秒重试**（之前只有 `npf_save`、同一条撤销通知重来、或下一次成功的存盘）。
3. 被拒绝并复原之后 `unsaved` 是修改之前的值（`npf_node_info.unsaved` 不再因为一次被拒的修改报“有东西没存”）。
4. 日志：状态文件写不进，在连续失败期间只记一次（之前每次失败一行），写上时记一行；超出上限时写的是“over its limit”（之前是一个无关的 `errno`）。新加四行：删分享码、同一所有者再次登录、`owner_reset` 没有可问的账户、配对因写不进被拒。
5. 写盘次数：带身份的配对少一次（握手里“等公钥”时不再存）；码已失效而被拒的配对不再存；口令错过之后再对多一次。码用完时 `share_del` 在存盘之后发。
6. `npf_callee_unpair`、`npf_callee_owner_reset` 的 `npf_callee_changed` 在存盘之后（之前在之前；都在同一次调用里，外面看不出先后）。
7. 第 1 步的三处角落：分享码配对新成员被拒后 `row_seq` 不再前进；状态满时生成分享码被拒，不再置 `unsaved`；内存不足以留下现状时这些操作拒绝（`error`、-2、-7），什么都不改。

还没做的（随所在的组）：

- `NPF_ESAVE` 的含义按第 2 节的表在 `npf.h` 与 security.md 里写成一条规则（F）。
- `bind_approve` 存不下声明时不发证明；`npf_callee_fresh` 写不进时留在安全模式（D）。
- `npf_callee_member_set` 放宽范围或期限时写不进即拒绝，远程管理员得到错误（现在答 ok）；名字与到期也受容量检查（E，问题 3）。

## 6. 怎么迁

| 组 | 内容 | 状态 | 测试 |
|---|---|---|---|
| 1 | `tx_begin` / `tx_commit` / `tx_back` / `tx_end`；三处手写的回滚换成事务（`scopes_change`、`share_made`、`admin_paired` 与 `share_row`） | 已做；快照后来换成结构体的复制 | `test_callee.c` 的 `commit_point`（UT-87）：表 `gives`，每个给出去的操作在“文件满到一个字节”“状态超出上限”“目录只读”下各做一次，断言被拒、内存（连同登录名）与文件逐字节不变、`unsaved` 不变、没有通知 |
| A | `taken`；`state_watch` 的重试；纯收回的操作改用它：`unpair`、`owner_reset`、`share_del`、`members_expire`、`gen_seen`、`op_pair_failed`、`share_synced`、`owner_reset_done` / `_ask`、`key_advance`、`succ_got`、`owner_key`、`on_cert`、`owner_refuse`、`owner_said`（无人、操作号） | 已做 | `commit_point` 的表 `takes`：目录只读时各做一次，断言立刻生效、`unsaved`、文件不变、该通知的通知了；目录可写后最后一项 5 秒内自己存上 |
| B | `op_revoke` | 已做 | `takes` 里的两项撤销：只读时返回 -1，目录可写后同一条通知再来才返回 0 |
| C | 配对的四条路径：`op_paired`、`key_admit`、`assist_paired`、`admin_paired`、`share_row`、`share_paired`、`account_key` 里所有者的公钥 | 已做 | `gives` 里四种配对在“目录只读”一栏从 0 改成 1，原因是 `error`；加一项所有者的公钥；码只剩最后一次时再做一遍（码还在、平台没被通知）；口令对了而配对被拒时错口令的计数照样清零 |
| D | 所有者与绑定：`bind_approve`、`bind_take`、`owner_said`（换所有者、清零不存盘的那一处）、`fresh` | 等问题 2 | `owners`、`grants`、`test_acct`、`test_userdata`；`devacct.sh` |
| E | 成员与分享码：`member_set`、`share_made` 与 `scopes_change` 提交之后的部分，`admin.c` 对 -2 的应答，`password_set` | 等问题 3、4 | `test_admin`、`test_contract`（`narrow`、`forget`）；`appres.sh`、`appshare.sh`、`admin.sh` |
| F | 收口：`npf_callee_save` 改成静态（入网写证书、`npf_save` 的重试各给一个函数），`npf_callee_changed` 只留给设置；`npf.h` 与 security.md 里 `NPF_ESAVE` 的一条规则 | 等 D、E | `scripts/check.sh` 全部；先查 npf 的模块有没有用到这两个函数 |

`callee.c` 相对改之前净增 111 行（2572 → 2683）：提交点 84 行，`taken` 18 行，`row_void`、存盘的两行日志、重试与一个头文件共 16 行，各操作合计 −7 行（含新加的四行日志与两处 R）。D、E 两组里还有 7 处手写的“存盘、复查”要收进来；要让文件比改之前短，靠的是 F 组把 `npf_callee_save` / `npf_callee_changed` 的外部入口收掉，以及 E 组把 `member_set` 的手写回滚换掉。

## 7. 待你决定

问题 1（快照的做法：复制结构体）、5（被拒之后 `unsaved` 退回）、6（配对因写不进被拒的原因是 `error`）已定并已实现。还开着的：

2. **平台已经定下的所有者**（`bind_committed`、welcome 里的所有者、`by_login`）。按性质是“给”，但平台已经提交，本机拒绝退不回平台那一边，反而立刻造成两边不一致。建议按 TAKE 处理：立刻生效、稍后保存（绑定声明仍在盘上，重启后平台再说一次时照样成立）。
3. **`npf_callee_member_set` 按方向分**：新范围不超出旧范围、到期不推后的是收回（立刻生效）；其余是给（写不进即拒绝，`NPF_ESAVE` 表示没变，远程管理员得到错误）。建议这样分。
4. **改口令**又给又收。建议按 TAKE：旧口令立刻失效，`NPF_ESAVE` 仍是“已生效、未保存”（现在的含义），每 5 秒重试。
