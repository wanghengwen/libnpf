# 设备状态的提交点

2026-11-28。已实现。本文说明设备状态（`state.json`：配对名单、所有者、分享码、成员范围、撤销、口令、设备证书）的每一处修改怎样落盘、落不了盘时怎样。代码在 `src/service/callee.c`；对外的规则在 security.md 8.6“状态文件写不进”、`npf.h` 的 `NPF_ESAVE` 与 `NPF_EKEEP`（一个返回码一个意思，libnpf.md“保存结果”）。不改 state.json 的格式。

## 1. 规则

状态的每一处修改属于两类之一，写不进文件（磁盘满、目录只读）或放不下（超过 512 KiB 的上限）时的结果只由类别决定：

| | 给出去 | 收回、记账 |
|---|---|---|
| 是什么 | 配对得到的行、所有者第一次记下的账户公钥、生成的分享码、成员范围里多出来的东西、推后或去掉的期限、名字、绑定声明 | 解除配对、删分享码、平台的撤销、成员到期、范围变小、期限提前、改口令、忘掉所有者、计数与锁定、账户公钥前进、设备证书；平台已经定下的所有者 |
| 为什么 | 只在内存里的授权重启后就没了，对方却以为拿到了 | 不能因为磁盘满就让被撤销的人继续用；平台已经提交的事本机拒收也退不回去 |
| 存下了 | 生效 | 生效 |
| 放不下 | 复原，拒绝 | 生效，未保存（放得下时写上） |
| 写不进 | 复原，拒绝：什么都没变 | 生效，未保存，每 5 秒重试，`npf_save` 也写 |
| 安全模式 | 拒绝 | 拒绝（不读也不改） |

**给出去**的修改在一个事务里：

```c
npf_callee_refresh(d);                  /* 操作的第一行：读入别的进程改过的文件 */
... 校验；其中收回的部分（到期、信任版本、计数清零）照常生效，各自收尾 ...
if (tx_begin(d, &t) < 0) 拒绝;          /* 留下现状 */
... 改内存 ...
if ((rc = tx_commit(d, &t)) < 0) 拒绝;  /* -1 放不下，-2 写不进：已经复原 */
... 提交之后才做的事：通知平台、让会话复查、日志 ...
```

`tx_begin` 把整个 `npf_callee` 复制到堆上，各行与各分享码的范围各复制一份；`tx_commit` 查容量、写文件，不成就 `tx_back`：释放现在的范围，把结构体里**状态的那一段**（`password` 到 `nkey_revokes`，`callee.h` 里连续的一段，含各行与所有者的登录名）整段拷回，`unsaved` 退回 `tx_begin` 时的值。复原逐位精确、不分配内存、不会失败，所以没有哪个操作要写自己的逆操作。`tx_end` 擦除并释放快照（里面有口令和分享码的秘密）。

**收回**的修改没有事务：改内存、记一行日志，然后 `taken(d, T_ALL | T_KEYS | T_NONE)`——写文件，写不上就留着 `unsaved`；然后按参数通知（`T_ALL` 是 `npf_callee_changed`：`paired_sync`、`key_sync`、问登录名、会话复查；`T_KEYS` 只 `key_sync`）。返回 0（已写）或 -1（还没写），用它的只有：本机接口返回 `NPF_ESAVE`，`op_revoke` 决定是否向平台确认。

**写文件只有一个函数**，`state_save`，静态；调它的只有 `tx_commit`、`taken`、`state_load`（用了副本或去掉了旧行时）、`npf_callee_fresh` 和 `npf_callee_flush`。`npf_callee_flush` 是文件外唯一的入口：有 `unsaved` 时把生效的状态写进文件，不读入这期间文件被别的进程改成的内容（2.5），`npf_save` 与每 5 秒的 `state_watch` 调它。连续写不上时只记一次“cannot write”，写上时记一次“written”。状态推送的钩子 `on_save` 在 `state_save` 的开头，所以每一次提交、每一次收尾都触发它。终端自己的 `terminal.json`（`src/api/acct.c` 的 `npf_acct_save`，不在本文的状态里）照同一条规矩重试：写不上时记下 `unsaved`、5 秒后再写，`npf_save` 也写，`npf_node_info.unsaved` 也算它。

对着代码核出来的三条规矩：

1. `tx_begin` 不读入外部改动（那是操作的第一行）。快照点在“给”的修改之前、同一操作里“收回”的部分之后，否则复原会把已经生效的到期、计数清零也退回去。
2. 内存之外的东西（通知平台 `share_del`、`lock_report`、在途的请求、会话自己的授权、会话复查）只在提交之后动：复原退不回它们。`share_at`（清掉失效的码并通知平台）因此只出现在快照之前或提交之后；事务里要让码失效时只把次数置零或直接删掉，通知留到提交之后。
3. 复原之后，指向各行的指针仍然有效（行在数组里的位置不变），指向范围的指针失效。

**请求的一方看到什么**：

| 入口 | 给，没存下 | 收回，没写进 |
|---|---|---|
| 配对（握手） | `call_end{error}`；放不下 `forbidden` | 生效 |
| 隧道里的 `admin_*`、`bind_approve` | `internal_error`；放不下 `bad_request`；什么都没变 | 答成功（确实生效了），管理日志注明“in force, not written yet” |
| `npf.h` | `NPF_EKEEP`（`npf_share_new` 的回调也是）：被拒绝，什么都没变 | `NPF_ESAVE`：已生效，还没写下 |
| `callee.h` | `npf_callee_member_set` -5（放不下 -4）、`npf_callee_narrow` / `_drop` -2、`npf_callee_share_new` 的回调 -7 | -2 |
| 平台的通知 | — | `revoke` 写上了才确认，同一条通知再来时再写 |

四处要说明的归类：

- **`npf_callee_member_set` 按方向分**：新范围不超出旧范围（`npf_scope_within`：每一项都是原来有的资源，功能不多）且期限不推后的是收回；范围里有新东西、期限推后或去掉、名字，是给。一个请求里两种都有时整个按给。名字什么也不收回，又可能放不下，所以按给。
- **平台定下的所有者**（`bind_committed`、welcome 里的所有者、`by_login` 设备上登录的账户）按收回：平台已经提交，本机拒绝只会造成两边不一致；绑定声明仍在盘上，重启后平台再说一次照样成立。相应地 **`bind_approve` 是给**：声明写进了才签证明，否则平台会提交一个设备重启后不认的所有者。
- **改口令**按收回：旧口令当场作废。
- **`npf_resource_grants_narrow` / `_drop`** 是有名字的例外：性质是收回，但应用要依据“已经存下”才做下一步（先收窄、再开放新功能），所以走事务，没存下是 `NPF_EKEEP`。

**`npf_callee_fresh`**（安全模式的出口）两类都不是：新状态写进了才离开安全模式，写不进返回 -2、仍在安全模式、没有待保存的（重启读到的还是损坏的文件）。

**代价**：`tx_begin` 复制 78 KB 的结构体加各范围（最大的状态 453 KB），约 0.07 ms（原型上测的）；存盘与容量检查各做一次 `state_out`，最大的状态 1.5 ms（-O2），常见的 20 行状态 29 µs。授权呼叫（最热的路径）不改状态；`tx_begin` 只出现在已经通过验证的人发起的操作里；错口令是收回，不做快照。

## 2. 清点：每一处修改属于哪一类

R = 先 `npf_callee_refresh`；通知一栏：C = `npf_callee_changed`，K = 只 `key_sync`，L = 日志。

### 2.1 握手里的修改（主叫发起）

| 函数（做什么） | 类 | 通知 | 说明 |
|---|---|---|---|
| `op_paired` 开头：口令对了，`fails`、`lock_secs` 清零 | 收回 | — | 计数本来是零就不写；配对随后被拒时清零仍然生效 |
| `admin_paired`（口令配对：新管理员行；成员行换成新行） | 给 | C L | 旧行连带的码与绑定声明在同一次提交里作废（`row_void`），对平台的通知在提交之后 |
| `share_row` + `share_paired`（码配对成员：行新建或并入，码扣一次） | 给 | C L | 行与扣掉的那一次是一次提交，被拒不扣次数；用完的码在这次提交里删掉，`share_del` 在提交之后发 |
| `share_paired`（所有者、管理员用码：只扣次数） | 收回 | C L | |
| `assist_paired`（协助码：扣次数，会话得到码内的范围） | 收回 | L | 给出去的只是这一次会话，没有重启后会丢的东西 |
| `account_key`：所有者的公钥第一次填入 | 给 | L | 自己的一次提交 |
| `gen_seen`（账户的信任版本变新：删它的行，或清所有者） | 收回 | C L | |
| `key_advance`、`succ_got`（账户公钥沿继任声明前进） | 收回 | K L | 丢了下次呼叫再推 |
| `op_pair_failed`（错口令、错码的计数；锁定；错满删码） | 收回 | L | |
| `members_expire`（到期的成员删行；每次会话与每 5 秒） | 收回 | C L | |
| `share_at`（失效的码删掉并通知平台） | — | — | 自己不存盘：读回时同样丢弃（规矩 2） |

`op_grant_check`、`op_authorized`、`op_password`、`key_admit` 自己不改状态，只经上面的函数。

### 2.2 平台的通知与应答

| 函数（做什么） | 类 | 通知 | 说明 |
|---|---|---|---|
| `op_revoke`（按终端、按行、按账户撤销，连带它们发的码、所有者） | 收回 | C L | `taken` 的结果就是给平台的应答 |
| `op_bind_committed` → `bind_take`（声明还有效：账户成为所有者，它的行删除） | 收回 | C L | |
| `npf_callee_owner_said`：`by_login` 设备上登录的账户成为所有者 | 收回 | C L | |
| 同上：平台说没有所有者 | 收回 | C L | |
| 同上：同一个所有者的新操作号；重置未应答时又登录（`owner_reset_pending` 作废） | 收回 | L | 两处合成一次写入；后一处单独发生时也写 |
| `owner_refuse`（拒收平台说的所有者：记下 `owner_reset_pending` 与账户、操作号） | 收回 | 调用者有警告 | |
| `npf_callee_owner_key`（本机终端手里的所有者公钥：只进不退） | 收回 | K L | |
| `owner_reset_done`、`owner_reset_ask`（平台答了，或没有可问的账户） | 收回 | L | |
| `share_synced`（登录后平台不再认的码删掉） | 收回 | L | 一个码也没少时不写 |
| `npf_callee_cert`（登录或入网拿到的设备证书） | 收回 | L | 与手里的相同时不写（每次登录都来） |

### 2.3 管理员的操作（本机 `npf.h` 与命令行，远程 `admin_*`）

| 函数（做什么） | 类 | 通知 | 说明 |
|---|---|---|---|
| `npf_callee_password_set`（新口令，计数与锁清零） | 收回 | L | |
| `npf_callee_unpair`（删一行或全部，连带码与绑定声明） | 收回 | C L | |
| `npf_callee_owner_reset`（忘掉所有者与码，记下要平台忘掉的账户） | 收回 | C L | 没写进时这一次不问平台，5 秒后问 |
| `npf_callee_member_set`（范围、到期、名字） | 按方向 | C L | 见第 1 节 |
| `scopes_change`（`npf_callee_narrow` / `_drop`） | 给（例外） | C | 提交之后：空了的码删除（收回，`T_NONE`）、在途的码、会话自己的授权 |
| `npf_callee_share_new` → `share_made`（平台给了定位符之后生成码） | 给 | 回调，L | 没存下：不留记录，让平台释放定位符 |
| `npf_callee_share_del` | 收回 | 通知平台，L | |
| `bind_approve`（签绑定声明，记下待确认的所有者，600 秒） | 给 | 管理日志 | 没存下：不签证明 |
| `npf_callee_fresh`（安全模式的出口） | — | C L | 写进了才离开安全模式 |

### 2.4 装入与重试（不是修改）

| 函数 | 做法 |
|---|---|
| `state_load`（启动、文件被别的进程改过） | 文件说了算；用了副本或去掉了旧行时自己写一次；重新装入后 C。有 `unsaved` 时不装入（2.5） |
| `npf_callee_flush`（`state_watch` 每 5 秒、`npf_save`） | 有 `unsaved` 时写；这期间文件被别的进程改过也照写（2.5） |
| `cmd.c` 的 `hosted_trust` 设置 | 改字段后 C：设置不在 state.json 里。这是 `npf_callee_changed` 在 `callee.c` 之外唯一的调用 |

合计：事务 7 处（`tx_begin`），`taken` 26 处，`state_save` 5 处调用（`tx_commit`、`taken`、`npf_callee_flush`、`state_load`、`npf_callee_fresh`）。

### 2.5 没写进的收回与文件被别的进程改过（2026-12-04）

收回的修改写不进时已经生效（第 1 节），内存里的状态比文件新。这时文件又被别的进程改了（`control = off` 时本机命令行直接改文件；npf 运行着、控制接口开着的时候命令行经它执行，不走这条路）：那个进程读到的是收回之前的文件，它写下的内容里被移除的人还在、撤销还没有。**生效的状态说了算**：`npf_callee_refresh` 在 `unsaved` 期间不装入文件（之前装入：被移除的行回到内存，随后的 `state_save` 又把它写回文件，撤销就此丢失），记一行警告（`state: … was changed while a change in force here waits to be written: the file's change is not taken`，每段 `unsaved` 期间一次）；文件能写时 `npf_callee_flush` 把生效的状态写上去，盖掉那次改动，做那次改动的人要再做一次。两边都保住需要逐条记下没写进的收回再合并，不值得：这是两个故障叠在一起的窗口（写不进，又在重试成功前被改）。单元测试 `test_callee.c`（撤销写不进、文件被改、再写：行不回来）。

## 3. 状态之外的字段

`tx_back` 只拷回 `password` 到 `nkey_revokes` 这一段和 `unsaved`；下表的字段它都不碰。`callee.h` 的约定：state.json 里有的字段（和随行的登录名）都放在这一段里，别的不放进来。重新装入（`state_load`）只写文件里有的字段。

| 字段 | 是什么 | 重新装入时 | 复原时 |
|---|---|---|---|
| `paired[].login`、`owner_login` | 平台给的掩码登录名，不在文件里 | 各行的随行清掉，`npf_callee_changed` 再向平台问；所有者的不动 | 在状态那一段里：回到 `tx_begin` 时的样子（复原不通知任何人，不会再问） |
| `share_reqs`、`share_q` | 在途的 `share_new`，各带所要的范围 | 不动；应答到时重新校验 | 不动；`scopes_change` 只在提交之后改它们 |
| `succ_asking`、`names_asked`、`owner_reset_asked` | 在途的请求 | 不动；应答到时按账户重新找记录 | 不动 |
| `shares[].by_call` | 只在生成中的码里有 | 文件外，进名单前已清零 | 同左 |
| `state_mtime` … `state_settled`（文件的戳） | 上次读写时的时间、大小、内容哈希、inode | 取读到的文件 | 不动：被拒的修改没有写成文件（先写临时文件再改名） |
| `state_loaded`、`damaged` | 读过一次；安全模式 | 由装入决定 | 不动；安全模式下不开事务 |
| `unsaved` | 生效了而没写进文件 | 不动 | 退回 `tx_begin` 时的值：之前没写进的收回仍然等着写 |
| `kept_said` | `unsaved` 期间文件被别的进程改过：警告说过了（2.5） | 不动 | 不动 |
| `alog_at`、`alog_n` | 远程管理日志的限速 | 不动 | 不动（退回去的话被拒的请求就不计数了） |
| `recheck`、`t_watch` | 待做的会话复查；5 秒的看护 | 不动（装入后会安排复查） | 不动：之前的收回安排的复查仍然要做 |
| `state_path`、`number`、`seed`、`default_pw`、`hosted_trust`、`machine_peers`、`by_login`、`policy`、`ops`、`node`、`on_change`、`on_save` | 常量、设置、接线 | 不动 | 不动 |

## 4. 测试

| 测试 | 内容 |
|---|---|
| `test_callee.c` `commit_point`（UT-87）表 `gives` | 12 个给出去的操作，在“文件满到一个字节”“状态超出上限”“目录只读”下各做一次：被拒，内存（连同登录名）与文件逐字节不变，`unsaved` 不变，没有通知 |
| 同上，表 `takes` | 13 个收回的操作在目录只读时各做一次：立刻生效，`unsaved`，文件不变，该通知的通知了；目录可写后写上，最后一项 5 秒内自己写上 |
| 同上，`login_writes`、`bind_given` | 没有变化的证书与 `share_sync` 不写；`bind_approve` 存不下时没有证明、没有声明；`bind_committed` 只读时立刻生效 |
| `test_callee.c` 其余 | `owners`：`owner_reset_pending` 作废时写进文件；安全模式：`npf_callee_fresh` 写不进时仍在安全模式 |
| `test_policy.c`（UT-75） | `npf_scope_within` |
| `tests/api/test_admin.c`（AP-18） | 目录只读时 `admin_member_set` / `admin_label` 给的被拒（`internal_error`），收回的与 `admin_unpair`、`admin_share_del` 答成功并生效 |
| `tests/api/test_contract.c`（AP-19、AP-24） | `npf.h`：`npf_pairing_scope_set` / `_until_set` 收回的方向 `NPF_ESAVE`、给的方向与 `_label_set` `NPF_EKEEP`（只看返回码就分得出）；`npf_resource_grants_narrow` / `_drop` 没存下时 `NPF_EKEEP`、什么都没变 |

## 5. 相对之前（2026-11-28 之前）的对外变化

1. 口令配对、分享码配对、所有者第一次记下账户公钥，在状态写不进时被拒绝（`call_end{error}`）；之前内存里生效、重启后丢失。被拒的分享码配对不扣次数。
2. 成员的范围多出东西、期限推后或去掉、名字，写不进时什么都不改；远程管理员得到 `internal_error`（之前内存里生效并答成功），本机接口得到 `NPF_EKEEP`（2026-11-28 同日加的返回码：`NPF_ESAVE` 只表示“已生效、还没写下”）。名字与期限也受容量检查（之前只查范围）。
3. `bind_approve` 存不下声明时不签证明（之前证明照发）。
4. `npf_callee_fresh` 写不进时仍在安全模式（之前内存里离开了安全模式，重启又回来）。
5. 收回的修改没写进时每 5 秒自己重试（之前只有 `npf_save`、同一条撤销通知重来、或下一次成功的存盘）。
6. `owner_reset_pending` 因再次登录作废时写进文件（之前同一所有者、同一操作号时只在内存里清掉，重启后又去问平台）。
7. 每次登录不再无条件写两次状态文件（证书没变、分享码没少时不写）；带身份的配对少写一次。
8. 被拒绝并复原之后 `unsaved` 是修改之前的值；状态文件写不进的日志在连续失败期间只记一次，写上时记一行。新加的日志：删分享码、生成分享码（只有定位符）、成员被修改、同一所有者再次登录、`owner_reset` 没有可问的账户、配对或绑定因写不进被拒、新的设备证书。

`callee.c` 的行数：改之前 2572，现在 2735（+163）：提交点（`tx_*`）84 行、`taken` 18 行、`npf_callee_flush` 与 `npf_callee_cert` 各一个小函数，其余是各操作里补上的拒绝分支、日志与注释。手写的“存盘、复查”与三处手写的回滚都没有了，但每个给出去的操作多出的“开事务、提交、被拒”几行比省下的多：文件没有比改之前短。
