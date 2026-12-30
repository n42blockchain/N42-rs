# N42 定制修改清单

## 模块1: primitives-traits
### 定制文件:
- `crates/primitives-traits/src/header/clique_utils.rs` - **N42独有**, 提供 clique 签名恢复和 seal hash 计算
- `crates/primitives-traits/src/header/mod.rs` - 导出 `clique_utils` 模块

### 定制内容:
- `recover_address()` - 从区块头恢复签名者地址
- `seal_hash()` - 计算 clique 共识用的 seal hash
- `recover_address_generic()` - 泛型版本
- `seal_hash_generic()` - 泛型版本

## 模块2: consensus
### 定制文件:
- `crates/consensus/consensus/src/lib.rs` - 扩展 `Consensus` trait

### 定制内容:
- `prepare()` - APoS 准备区块头
- `seal()` - APoS 签名封装
- `snapshot()` - 获取快照
- `propose()` - 投票提案
- `discard()` - 撤销提案
- `proposals()` - 获取当前提案
- `total_difficulty()` - 获取总难度
- `wiggle()` - 计算 wiggle 时间
- `set_eth_signer_by_key()` - 设置签名者
- `get_eth_signer_address()` - 获取签名者地址
- 自定义错误类型: `SignHeaderError`, `SaveSnapshotError`, `NoSignerSet`, `AposErrorDetail`

## 模块3: storage
### 定制文件:
- `crates/storage/db-api/src/models/beacon.rs` - **N42独有**, beacon 数据模型
- `crates/storage/db-api/src/tables/mod.rs` - 添加 beacon 相关表

### 定制内容:
- `BeaconStateRecord` 表
- `BeaconBlockRecord` 表
- `BeaconNum2Hash` 表
- `PlainValidatorState` 表
- `ValidatorsHistory` 表
- `ValidatorChangeSets` 表
- QMDB 读取钩子（`reth_storage_api::n42_state`：`on` / `verify` 模式，`N42_HASHED_TABLES=off`
  时拒绝未应答的读取）与分块并行的 hashed post-state：最新状态在
  `crates/storage/provider/src/providers/state/latest.rs`；历史/叠加状态自 reth v2.7.0 起在
  `crates/storage/storage-overlay/src/provider.rs`（上游删除了 `HistoricalStateProvider`，
  该 crate 为此新增 vendored，见 `docs/RETH_2_7_0_UPGRADE.md`）
- `crates/storage/provider/src/providers/database/provider.rs`：`N42_HASHED_TABLES=off` 时不写 hashed 表
- QMDB 链上不再回滚/重建 MPT trie 表（`reth_storage_api::n42_state::qmdb_owns_state()`：注册了 QMDB
  读取器即为真，每个已初始化的 QMDB 节点都会注册）：`provider.rs` 的 `unwind_trie_state_from` 不计算、不写
  trie reverts（hashed 状态、历史索引与读取器的 `on_state_unwound` 照旧）；`storage-overlay/src/manager.rs` 的
  `OverlayManager::compute_block_trie_updates` 返回空的 trie 更新（与同链内存块一致）；`storage-overlay/src/builder.rs`
  的 `build_state_trie_overlay_at_frontiers` 在需要回滚（锚点低于 `Finish`，如重组新分支执行所在的状态）且
  `trie_changesets` 时不再走 changeset 缓存的数据库回退，trie 节点为空，hashed 状态回滚照旧
  （测试 `a_qmdb_overlay_below_the_persisted_head_computes_no_trie_reverts`）。没有读取器时与上游
  逐字节相同。起因：mxcp1-s 中 rs 1 在 14,700,663 的深度 1 重组——旧头已持久化（profile 1 每个规范块立即
  持久化），引擎经 `canonical_block_by_hash` 读回它时 changeset 缓存未命中，回退到
  `compute_range_trie_changesets`，对 chain 94 的 670 万 hashed 账户在空 trie 表上算整棵 MPT 根，
  forkchoice 应答 15.2 s；随后的 unwind 把这棵树写进了 `AccountsTrie` / `StoragesTrie`（该 datadir 上
  728,717 + 2,251 行）。`changeset_cache.rs` 的数据库回退处加了计数探针
  （`n42_state::trie_revert_computes`，不改变行为）。测试：`crates/storage/provider/tests/n42_qmdb_unwind.rs`
  （独立进程，注册读取器）与 `n42_persist_tests.rs` 的
  `without_a_qmdb_reader_an_unwind_computes_and_writes_trie_reverts`
- 读取器的 `on_state_unwound`（QMDB 读视图沿日志后退）在 unwind 的数据库事务提交之后才调用：
  `unwind_trie_state_from` / `remove_state_above` 只把目标块记在 provider 上
  （`n42_persist::N42PendingUnwind`，取本事务内最低的块），`DatabaseProvider::commit` 在 MDBX 提交后
  （unwind 顺序下在等待提交前的读者之后）通知读取器；事务出错或未提交即丢弃时读视图不动。以前在 unwind
  开始时就通知，之后出错则数据库回滚而读视图停在回退后的位置，下一批持久化遇到断档即作废读视图。
  `on_state_persisted` 仍在提交前调用（读视图超前时由保留的日志应答旧版本读者，回滚的批次会再次持久化）。
  测试 `a_qmdb_view_is_not_stepped_back_by_an_unwind_that_does_not_commit`
- reth v2.7.0 删除的 `MemoryOverlayStateProvider` 保留在 vendored 的
  `crates/storage/provider/src/providers/state/memory_overlay.rs`（N42 新增文件，
  `n42_engine_types::memory_overlay` 重新导出）；`BlockchainProvider::state_provider_for_state`
  （`latest` / `pending` / `state_by_block_hash` 在内存块上的状态）默认用它逐读遍历内存块、
  其下是持久化锚点的状态（`n42_layered_state_provider`），不再走上游按 tip 摊平整个内存链的
  `ExecutionOverlay`；`N42_OVERLAY_READS=upstream` 恢复上游路径（loop308 的跟随者减速，见
  `docs/RETH_2_7_0_UPGRADE.md`）
- `crates/storage/provider/src/providers/state/overlay_filter.rs`（N42 新增文件）：每个内存块一个
  split-block Bloom 过滤器（512 位块、每键 8 位、11 位/键，约 1% 假阳性，147k 账户约 200 KB），
  覆盖该块 `BundleState` 的地址（账户与存储读）和合约代码哈希（字节码读）。
  `MemoryOverlayStateProvider` 逐块读之前先查过滤器，未命中即跳过该块，命中照旧探测，结果按构造不变。
  过滤器按执行输出（`Arc` 地址 + `Weak` 校验）缓存在有界侧表（64 项，块释放即淘汰），
  在第一次有覆盖层打开在该块上时由后台线程构建一次，打开者从不等待。`N42_OVERLAY_FILTER=0` 关闭。
  `N42_OVERLAY_FILTER_CAP`（默认 1024，下限 64）：过滤器缓存容量，须不小于内存中的块数，否则每次打开都会全部未命中并重建；满时淘汰最近最少使用的条目。
  计数器 `overlay_filter_skips` / `overlay_probes` 在 `N42_PHASE_TIMERS=1` 时打印在领导者的阶段行上
- `crates/storage/provider/src/providers/op_metrics.rs`（N42 新增文件）：`N42_STORAGE_OP_METRICS=0`
  时跳过每次操作的存储指标——静态文件写入器每追加一行交易/收据/发送者的计数与耗时直方图
  （`StaticFileProviderMetrics::record_segment_operation`）以及 RocksDB 每次点读写的指标
  （`RocksDBProvider::execute_with_operation_metric`）；未设置或其他值保持上游行为（loop314 剖析：
  `storage-*` 线程 8% 花在这些指标上）
- `crates/storage/storage-overlay/src/{manager,builder,provider}.rs`：`OverlayManager::without_state_trie_overlay()`
  （N42 新增构造函数）——不带 `state-ovly` 工作线程池，插入块时不预计算，执行叠加层改为分层
  （`ExecutionOverlay::layered`：按块从新到旧逐读查各块的 `BundleState`，不摊平、不缓存）；
  状态树叠加层（MPT 根/证明用）仍按需在调用线程上计算。由 `--engine.state-trie-overlay`
  （见模块6）选择
  （reth v2.11.0 起上游把管理器的共享状态收进一个 `Arc<OverlayManagerInner>`；N42 的 `layered`
  标志留在外层结构上，克隆仍只是一次引用计数加一）
- `vendor/dependency-repairs/reth-nippy-jar-2.12.1/src/writer.rs`：N42 的 `append_encoded_rows`
  （静态文件按块整段写入）在写入前先执行 `apply_pending_truncation()`——reth v2.11.0 把回滚时的
  截断推迟到提交（`prune_rows_deferred`），不先截断的话整段追加会写在被裁掉的字节之后；
  测试 `append_encoded_rows_after_a_deferred_prune_matches_per_row_append`。
  `static_file/writer.rs` 在上游的延迟截断之后再做 `N42_SF_DROP_CACHE` 的页缓存释放
- `vendor/dependency-repairs/reth-nippy-jar-2.12.1/src/writer.rs`：N42 的 `create_or_open_files`——`NippyJar::delete`
  先删数据文件、后删 `.off`，中途被杀掉会留下旧 `.off`；以后再建立同名文件时，上游只改写它的前 9 个字节，新偏移量接在
  旧偏移量之后，读出错误的行。现在先删掉旧 `.conf`、把旧 `.off` 重置为新文件的 9 个字节，再建立数据文件，
  重建途中任何一处被杀掉都落在 `n42_unfinished.rs` 能处理的状态；读不到文件状态（stat 出错）不当作“不存在”。测试
  `a_new_jar_takes_nothing_over_from_an_interrupted_delete`、`old_offsets_are_gone_before_the_data_file_is_made`、
  `an_old_config_is_gone_before_the_data_file_is_made`、`an_unreadable_data_file_is_not_taken_for_an_absent_one`
- `crates/storage/provider/src/providers/static_file/n42_unfinished.rs`（N42 新增文件）：新静态文件按“数据文件、`.off`、
  `.conf`”的顺序建立，在写 `.conf` 之前被杀掉（或磁盘写满）会留下一个空的数据文件，上游从此每次启动都拒绝。以读写方式
  打开目录、拿到写锁之后（`static_file/manager.rs` 的 `StaticFileProviderInner::new`，只加一处调用），每个段**最后**一个
  没有 `.conf`、也没有任何行的数据文件连同 `.off` 改名为 `<名字>.aside`（不删除），打一行 WARN，继续启动；下一个块重新
  建立它。其余没有 `.conf` 的文件（有行的、`.csoff` 非空的（它只在 `.conf` 之后才建立，说明该文件曾经完成）、不是最后一个的、一个段里有两个的）照旧拒绝；只读打开什么都不动。
  测试在 `static_file/n42_unfinished_tests.rs`
- `crates/storage/provider/src/providers/n42_save_watch.rs`（N42 新增文件）：一次落盘（`save_blocks` 到同一
  provider 的 `commit` 返回）运行超过 30 s 时，由独立线程写一行 `error`（区块范围、当前步骤，RocksDB 步骤带表名），
  此后每 30 s 重复，结束时一行 `info`；只报告，不结束进程。`DatabaseProvider` 为此多了 `n42_save` 字段，
  待提交的 RocksDB 批次（`PendingRocksDBBatch`）带上所写的表名（`docs/OPERATOR_FAULTS.md` 第 9 节）。
- `crates/storage/provider/src/providers/n42_persist.rs`（N42 新增文件）：持久化批次的计时器与开关
  （`docs/PERSISTENCE_COST_STUDY.md`）。计时器与上游 `save_blocks_*` 同在 `storage.providers.database`
  作用域：`save_blocks_pre_scope` / `_plain_reverts` / `_scope` / `_post_scope` / `_qmdb_persisted`、
  `save_blocks_account_history_{map,reads,batch}`（`rocksdb/provider.rs` 的 `write_account_history`
  三个阶段）、`save_blocks_sf_{headers,transactions,senders,receipts,account_changesets,storage_changesets}`
  （`static_file/manager.rs` 的 `write_segment`，含 `sync_all`）。不改变行为
- `N42_PERSIST_QMDB_IN_SCOPE=1`（默认关）：`save_blocks_inner` 把 QMDB 读视图的 `on_state_persisted`
  放到独立线程，与静态文件/RocksDB/MDBX 写并行，在 commit 之前 join（`run_with_qmdb_persisted`）。
  它只需要块列表与 QMDB forest，不读数据库事务
- `N42_ACCOUNT_HISTORY=on|off`（默认 `on`，与上游逐字节相同）：`off` 时 storage v2 批次只跳过
  RocksDB `AccountsHistory` 索引写（`RocksDBWriteCtx::write_account_history`）；账户 changeset
  （回滚来源）照旧写入静态文件。第一个缺索引的块作为缺口标记写入 `StageCheckpoints` 的
  `N42AccountHistoryGap` 键（与批次同一 MDBX 事务）；`IndexAccountHistory` 检查点照常推进（不触发
  启动时的 pipeline 一致性检查）。有缺口时：`HistoryReader::account_history_info` 只信任缺口以下的
  索引，缺口内用 changeset 扫描回答（`database/n42_account_history.rs`），扫描超过
  `N42_ACCOUNT_HISTORY_SCAN_MAX`（默认 100000 块）则返回点名该模式的错误，绝不返回错值；
  `rocksdb/invariants.rs` 的 `heal_accounts_history` 不修复（不 unwind）缺口内的范围；unwind 到缺口以下
  时删除标记（`update_pipeline_stages_after_unwind`）。`StoragesHistory` 不变
- `crates/storage/provider/src/providers/static_file/n42_sf.rs`（N42 新增文件）：交易静态文件段的写入开关
  （`docs/PERSISTENCE_COST_STUDY.md` 第 11 节）。`static_file/writer.rs` 新增两个方法（只加不改）：
  `append_transactions_encoded`（追加已按 `Compact` 编码好的行，tx 编号检查、段头范围与 offset
  与逐条 `append_transaction` 完全相同）与 `n42_start_writeback`（对数据文件调用
  `sync_file_range(SYNC_FILE_RANGE_WRITE)`，只是提示，失败忽略）；`static_file/manager.rs` 的
  `write_transactions` 改为经 `n42_sf::append_block_transactions` 写每个块。
  `N42_SF_PARALLEL_ENCODE=1`（默认关）：每块的行在 storage 线程池上按 4096 行一组并行编码，再按序追加，
  磁盘字节与串行路径逐字节相同；`N42_SF_EARLY_WRITEBACK=1`（默认关）：每块追加后启动数据文件回写，
  批次末尾的 `sync_all` 不变（持久性语义不变），只需等最后一块。测试在 `static_file/n42_sf_tests.rs`
  （两条路径逐文件逐字节比较、原读取器读回、同一文件混写与重启、unwind 后重写、崩溃自愈）；
  provider 的 dev-dependency 新增 `n42-tx-types`。两个开关同样覆盖 `Receipts` 与 `AccountChangeSets` 段：
  `writer.rs` 另加 `append_receipts_encoded` 与 `append_account_changeset_entries_encoded`（只加不改；后者向
  `begin_account_changeset` 开始的块追加已排序、已编码的条目，`.csoff` 不变），`manager.rs` 的
  `write_receipts` / `write_account_changesets` 改经 `n42_sf::append_block_receipts` /
  `append_block_account_changeset`。账户 changeset 的并行路径按 reverts 原顺序编码（`AccountInfo` 按引用转换），
  再对 `(address, 位置)` 排序（即按地址的稳定排序）后按序拼接，行与顺序与串行路径相同；串行路径即原代码。
  测试在 `static_file/n42_sf_seg_tests.rs`

## 模块4: network
### 定制内容:
- 增加了网络预算参数 (budget.rs)
- N42 特定的导入/验证逻辑

## 模块5: ethereum/evm
### 定制内容:
- `evm_env()` 中使用 `recover_address()` 获取 beneficiary（已过时：该 fork 早已退回上游。2026-09-13 起此逻辑在 `crates/n42/engine-types/src/n42_evm.rs`：非 HotStuff 链执行区块时，`evm_env` 与 `evm_env_for_payload` 以 Clique 封签恢复出的签名者为 beneficiary，与出块器的 coinbase 一致；HotStuff 链沿用区块头 beneficiary）
- `blob_max_and_target_count_by_hardfork()` 方法
- `vendor/dependency-repairs/evm2-66687c18`（vendored evm2，所有链生效）：交易预付成本
  `gas_limit * 费用上限 + blob 成本 + value` 改用 checked 256 位运算（`ethereum::checked_max_upfront_cost`），
  溢出即交易无效（新增 `HandlerError::OverflowPaymentInTransaction`，与 geth/gov5/revm 一致）；上游用
  `saturating_add`，余额 2^256-1 的发送者可通过余额检查。五个交易类型（legacy/2930/1559/7702/4844）
  与 `crates/n42/engine-types/src/native_tx_rules.rs` 的 `prepare` 同改；测试 `engine-types/src/upfront_overflow.rs`。
  升级 evm2 时须随 `N42-PATCH.diff` 一起重放（见其 `N42-PROVENANCE.md`）

## 模块6: node/builder
### 定制文件:
- `crates/node/builder/src/launch/executed_inserts.rs`（N42 新增）
- `crates/node/builder/src/launch/engine.rs`（引擎循环多一个 select 分支）
- `crates/node/builder/src/lib.rs`（`pub use launch::executed_inserts`）
- `crates/node/builder/src/launch/invalid_latch.rs`（N42 新增，2026-11-20）：单向闩锁加三个包装层（引擎树的 payload validator、共识、回填同步），在 reth 首次把块记为无效或引擎树离开空闲回填状态之前置位；`N42_SKIP_OWN_NEW_PAYLOAD=1`（默认关闭）仅在闩锁未置位时跳过自己块的 `newPayload`。包装层转发全部方法，开关关闭时行为不变。在 `launch/engine.rs` 接线
### 定制内容:
- 一条进入引擎循环的通道：节点把自己已经执行过的块（`BuiltPayloadExecutedBlock`）交给引擎，
  循环转成 `EngineApiRequest::InsertExecutedBlock` 并回执。reth 只对 payload 事件流里带执行结果的
  payload 走这条路，以太坊 payload 类型不带；N42 的共识在构建之后才封装块头、哈希会变，
  所以由节点自己配对（`bin/n42/src/payload_serve.rs`）。纯增量，默认对上游行为无影响。
- 引擎循环逐消息计时（`launch/engine.rs`，target `n42.engine.loop`）：每条消息（`orchestrator` / `built_payloads` / `executed_insert`）耗时不低于 `N42_ENGINE_LOOP_TRACE_MS`（默认 5，0 = 全部）时记一行 `engine loop message`（`took_ms`、`idle_before_ms`、块号哈希）；每 5 秒一行 `engine loop summary`（各类的 count / total_ms / max_ms 与 busy_pct / idle_pct）。只加日志与计数，不改行为；原有 300 ms 警告不变。
- `--engine.state-trie-overlay <bool>`（环境变量 `RETH_ENGINE_STATE_TRIE_OVERLAY`，
  `crates/node/core/src/args/engine.rs` 新增字段 `state_trie_overlay: Option<bool>` 与
  `EngineArgs::state_trie_overlay_enabled(genesis)`）：未设置时，genesis 声明 QMDB 状态承诺或
  `N42_HASHED_TABLES=off` 则为 false，否则 true。`launch/engine.rs` 据此创建
  `OverlayManager::new(池)` 或 `OverlayManager::without_state_trie_overlay()`；
  `crates/ethereum/cli/src/app.rs` 在 false 时把运行时的 `state-ovly` 池缩到 1 个（空闲）线程
  （reth v2.7.0 默认 4 个，loop309/310 每轮约 22k CPU 单位，见 `docs/RETH_2_7_0_UPGRADE.md`）
- `--rpc-cache.max-headers`（别名 `--rpc-cache.max-envs`）：reth v2.11.0 删除了这个本就无效的参数；
  `crates/node/core/src/args/rpc_state_cache.rs` 以隐藏字段 `n42_legacy_max_headers` 保留它（接受并忽略），
  因为 `scripts/fleet7-env.sh` 仍传它，A/B 对照用同一启动行跑新旧两版二进制
- `N42_ENGINE_EXEC_CACHE=on`（未设置或其他值即跳过；不改任何 fork 的 reth crate，代码在
  `crates/n42/qmdb-reth/src/exec_cache.rs`，由 `QmdbEngineValidatorBuilder` 包装引擎树的验证器）：
  QMDB 链上默认跳过——以"已执行"方式插入引擎的块不再写入 reth 的跨块执行缓存
  （`on_inserted_executed_block` 里的 `insert_state`，一个 16.3 万笔交易的块在引擎线程上
  14-46 ms）；其余效果照旧（延迟排序的 trie 数据在 `deferred-trie` 工作线程上计算，
  `ExecutedBlock` 不变；只少记 reth 私有的三个排序直方图）。N42 路径上没有任何读者：跟随者
  在已发布的分片上执行，出块器有自己的状态路径；reth 自己执行的块按父哈希取缓存，哈希不符时
  拿到清空的缓存，不会读到错误状态。以前哪个节点付这笔开销取决于启动顺序（错过 view 1 那个
  未提交的块 1 的节点，见 `docs/INDUSTRY_SURVEY_2026_10.md` 11.11）。`on` 恢复上游行为做 A/B；
  非 QMDB 链始终是上游行为。启动时打印一行 `executed inserts and reth's cross-block execution cache`
  （`mode=skip|update`）。

## 跟随者直接导入的交接路径（不改任何 fork 的 reth crate）:
- `N42_HANDOFF_ON_LANDED=1`（默认关；代码在 `bin/n42/src/follower_import.rs` 的
  `handoff_on_landed` / `note_handed` / `wait_until_parent_handed`，`payload_serve.rs` 在引擎对
  直接导入的块答复 `newPayload` VALID 时记下该块）：在父块已发布输出上执行的块，交给引擎前只等
  父块的直接导入被引擎答复，不再等父块成为 canonical。reth 的 `InsertExecutedBlock` 只检查块号
  不低于 canonical 高度、树里没有，然后挂到父块下；`newPayload` 对树里已有的块答 VALID；之后的
  forkchoice 经树把父块和本块一起变成 canonical；QMDB 森林里本块的树在交接前已由本块的根任务
  建好，`on_canonical` 照常找到；持久化只写 canonical 块。原来等 canonical 要等父块的提交
  forkchoice（验证者在父块导入答复后才发，引擎线程上 30-36 ms）再加最多 20 ms 的轮询（变成
  canonical 不唤醒任何等待者），见 `docs/INDUSTRY_SURVEY_2026_10.md` 11.12。打开后被记下的块
  立即唤醒子块的等待；集合有界（64）；父块走引擎自己的路径时仍按 canonical 判断（20 ms 轮询兜底），
  超时（3 s）行为不变。`direct import` 两行新增 `handoff_wait_us` 与 `handoff_before_canonical`
  （交接时父块是否尚未 canonical；开关关闭时恒为 false）。
- 构建路径的两半并行合并（`FrozenShards::merged_timed`，`crates/n42/engine-types/src/output_shards.rs`）：
  账户表与回滚集两半同时做，拼装顺序不变，结果与原合并逐字段相同（测试覆盖）。原开关
  `N42_SHARDS_MERGE_OFF_PATH`（连同 `N42_FOLLOWER_CHECK_ON_SHARDS`、`N42_FOLLOWER_SHARDS_KEPT`）
  已随跟随者运行期死代码的分片合并路径一起退役（F6a / I1，2026-11-08；`crates/n42/env/src/retired.rs`，
  设了只警告一次）。
  该行无论开关都新增 `merge_ms`、`merge_wait_ms`（交接在 join 处等了多久）、`merge_state_ms`、
  `merge_reverts_ms`、`merge_append_ms`、`merge_mode`，以前合并时长只在 debug 行里。

## 出块器链式构建叠放的自建块层数（不改任何 fork 的 reth crate）:
- `N42_LEADER_LAYERS=2..8`（默认 2，即原行为；上限自 2026-10-07 由 4 提到 8，见下文第 18 节条目；其他值打印警告并按 2；`N42_GRANDPARENT_SHARDS=0`
  时为 1，只叠父块；代码在 `crates/n42/engine-types/src/direct_build.rs` 的 `leader_layers` 与
  `opener_on_sealed_parent_with`）：在父块封印时开始的链式构建，把父块及其最近的 `层数-1` 个自建
  祖先（各自的冻结分片 + 残余，或 `StateReady` 后的整 bundle，均在封印哈希下）叠在引擎状态之上，
  引擎只需持有最深一层之下的块（2 层为 N-3，3 层为 N-4，4 层为 N-5）。E=1 时引擎在构建开始时落后
  两到三块，5-15% 的构建开始时落后四块（`docs/SHARED_EXECUTION_SCOPE.md` 8.2），多一层即可覆盖。
  一层的内存约为一个块的分片集合（163,000 笔约 40 MB，200,000 笔约 50 MB，250,000 笔约 65 MB，
  与构建存储和在途构建共享 `Arc`）。释放：新父块的 `keep` 释放不在其祖先链上的层（链前进时最老的、
  被放弃构建的分支、不相关的块）；canonical 通知（`bin/n42/src/main.rs` 的订阅者调用
  `leader_layers::on_canonical`）释放比引擎 tip 低 `层数` 块及以上的层（交接给其他执行层之后、
  被放弃的分支）；持久化本身不释放（持久化的块先已 canonical）。释放从不影响正确性：找不到层的构建
  少叠几层、等较浅的锚点。
  与层数无关的修正：最深的锚点不在引擎里时，等的是这个锚点本身（先落地的那个），而不是像以前那样
  轮询祖父块（引擎晚一次导入、60-90 ms 后才有）；等待由同一个 canonical 订阅唤醒
  （`direct_build::engine_landed`，未接线时仍为 2 ms 轮询，接线后 20 ms 兜底），超时（150 ms，
  再等父块 QMDB 根与 `Complete`）行为不变。`seal-first build phases` 一行新增 `state_wait_us`，
  `state_wait_split` 新增 `open_layers`（叠放层数，含父块）、`open_fallback`（是否等了引擎）、
  `open_engine_us`（该等待）、`open_keep_us`（`keep` 及其释放的层的析构）、`open_provider_us`
  （锚点状态的首次查找）；`state_wait_on` 新增具名原因 `layer_release` 与 `provider_open`，
  `open` 只剩无法归类的部分。

## 出块器并行执行的批次分派（不改任何 fork 的 reth crate）:
- `N42_BUILD_ONE_WAVE=1`（默认关；代码在 `crates/n42/engine-types/src/parallel_transfer.rs` 的
  `build_one_wave`、`batch_groups_one_wave` 与 `execute_for_build_opts`）：出块器的执行批次每个线程最多
  一个（批次数 = min(构建池线程数, 发送者组数)），按前缀和把整组按候选顺序切成大小相近的批次（每批与
  `总数/线程数` 至多差一组），并且一次性逐批 `spawn` 到构建池（每批一个任务，空闲线程直接取走），
  而不是原来最多两倍线程数的批次、由一个线程二分递归分发。原方式下第二波批次要等第一波某批结束
  才开始：loop334 L3FS70（200,000 笔、400 个 500 笔的发送者段、32 线程、58 批）的
  `batch_start_skew_ms` 等于 `batch_median_ms` + 2-3 ms（相关系数 0.96），执行是两个批次长。
  批次仍是整组发送者、候选顺序，和换一个池大小时一样；状态、收据、gas 与回滚逐项相同（测试比较
  QMDB 操作、gov5 收据根与 bloom、累计 gas、graft 后账户与回滚、输出分片合并后的 bundle）。
- `seal-first build phases` 一行无论开关都新增：`batch_first_start_us`、`batch_last_start_us`、
  `batch_dispatch_us`（每个跑过批次的线程都已开始其第一批的时刻；两波时 `batch_last_start_us` 减它
  即第一波长度）、`batch_last_end_us`（均为相对交给池的时刻）、`batches`、`batch_threads`、`one_wave`；
  帧选择的拆分 `start_walk_ids_us`、`start_walk_check_us`、`start_walk_settle_us`、`start_walk_us`；
  父块封印之后到本构建开始的路（`crates/n42/engine-types/src/post_seal.rs`，仅观测）：
  `prev_seal_to_header_us`（chain header 写给验证者）、`prev_seal_to_answer_us`（答复写完）、
  `prev_seal_to_request_us`（本构建请求的第一个字节）、`prev_seal_to_entry_us`（进入 `build_on_own`）、
  `prev_seal_to_start_us`（本构建开始）、`prev_seal_to_import_us`（任一密钥按头部导入父块的第一个请求，
  E=1 时即 leader 提案之后）；`sealed_unix_us`（本块封印的墙钟，用于与验证者的 `proposal sent`、
  `block committed` 行对齐）。`next_start_gap_ms` / `next_entry_gap_ms` 改为在构建开始时记录：以前在
  完成时才读上一次封印，那时已被本块自己的封印覆盖，所以一直是 0。

## 多个验证者密钥共享一个执行层（不改任何 fork 的 reth crate）:
- `N42_IMPORT_ONCE=1`（默认关；代码在 `bin/n42/src/import_once.rs`，由 `payload_serve.rs` 的
  `OWN_BLOCK`、`COMPACT_BODY`、`FOREIGN_BODY`、`NEW_PAYLOAD` 四条导入路径使用）：按块哈希登记，
  每个执行层每块只导入一次。第一个请求照旧做全部工作；同一哈希的后续请求（任何连接、任何密钥）
  不解码、不组装、不执行，等第一个请求的检查完成即收到 CHECKED，导入落地后收到同一个最终状态；
  导入完成后才到的请求直接从登记表答复。哈希在任何工作之前取得：`OWN_BLOCK` 解头部，
  两条 body 路径读帧里声明的哈希，`NEW_PAYLOAD` 从帧里直接读（不解码 19 MB 的 payload）。
  第一个请求没有给出最终状态就结束（连接断开、路径拒绝、引擎失败）时登记重置，等待者之一接手。
  只有 VALID/INVALID 会答复之后到的请求；SYNCING/ACCEPTED 只答复当时在等的请求。
  leader 自己的块：不论 leader 的 `OWN_BLOCK` 还是其他密钥的 body/payload 先到，都只把构建结果
  交给引擎一次（compact body 先到时按头部找到本节点的构建，按头部导入而不组装执行）；找到构建即
  发布 CHECKED（构建本身就是本执行层的结果）；共享时若验证者在封块时构建（`N42_BUILD_ON_SEAL`），
  payload 路径对构建用 `find` 而不是 `take`，与 `OWN_BLOCK` 一致。登记表保留最近 64 个哈希，
  先淘汰已完成的；仍在工作的条目超过 128 个才淘汰。与 `N42_VOTE_BEFORE_SLOT=1` 同时设置时启动报错
  （保留执行由一个验证者释放，无法在密钥间共享）；运行中收到带 `HOLD_EXECUTION` 的请求时答复错误。
  `own block imported by header`、`direct import` 两行和 `raw newPayload` 新增 `once_reqs`
  （本块到目前的请求数）、`once_served`（其中从登记表答复的）、`once_imports`、`once_blocks`、
  `once_takeovers`（启动以来累计；`once_imports == once_blocks` 即每块每执行层一次导入），
  开关关闭时恒为 0。关闭时每条路径与以前逐字节相同（测试覆盖）。
  本执行层自己构建的块：三条跟随者路径（compact body、foreign body、payload）在任何组装或解码之前
  按头部识别（同父块、块号、根、gas、交易根的保留构建；封块会把 withdrawals root 改成 gov5 的奖励
  承诺，两种形状都比较——原来按原值比较，loop328/330 中 1,179 个自建块有 1,175 个被再执行一次），
  立即回 CHECKED，等构建完成后按头部交给引擎、回最终状态；构建被放弃时才走普通导入。各行新增
  `own_from_build`（从构建导入的自建块，累计）与 `own_executed_again`（被再执行的自建块，累计，应恒为 0；
  发生时另有 warn 行）。

## 交易供给路径：ingest、队列闸门与剪枝（不改任何 fork 的 reth crate）:
- `N42_INGEST_RUNTIME=1`（默认关；代码在 `crates/n42/tx-ingest/src/runtime.rs`，由 `n42_tx_ingest::spawn_serve`
  使用）：ingest 的监听、每个连接的读循环、闸门、解码、答复、admitter、闸门 watcher 与 5 s 统计行都跑在
  自己的 tokio runtime 上（线程名 `n42-ingest`，异步 worker 数 `N42_INGEST_RUNTIME_WORKERS`，默认 8，
  限 1..=64），不再与执行层主 runtime 共用。恢复（attested frame 检查或逐笔验签）在这个 runtime 的
  blocking 池上运行，并且在 blocking 线程上取恢复槽（`N42_TX_INGEST_RECOVER_PARALLEL` 个，一个普通的
  计数信号量，线程阻塞等待），连接任务既不持有也不 await 许可，所以不会出现"许可已发给一个还没被
  调度的任务"的车队（`docs/SHARED_EXECUTION_SCOPE.md` 10.2）。blocking 池的线程上限 = 槽数 + 2（无界时
  512）。`acq_us_per_frame` 此时是 blocking 线程上等槽的时间，`spawn_us_per_frame` 是此前的交接。
  runtime 建不起来时退回主 runtime 与原来的异步信号量，并打 warn。线上协议与 flood 的帧格式不变。
- `N42_QUEUE_PRUNE_THREAD=1`（默认关；代码在 `bin/n42/src/queue_prune.rs`）：每个已提交块的队列剪枝
  （own block settle、lanes/帧索引/taken 列表移除、by-hash 索引移除）从主 runtime 的 tokio 任务移到专用
  线程 `n42-queue-prune`；tokio 任务只转发通知（并照旧调用 `canonical_head::saw`）。线程醒来时取走所有
  已到的通知（合并唤醒，逐块按序处理）。`canonical blocks pruned from the queue` 一行新增 `fold_us`、
  `lock_us`、`free_us`、`frames_swept`、`coalesced`、`prune_wait_ms`；`remove_us` 现在只是持锁移除的时间。
- 无开关的内部改动（行为相同）：
  - 闸门与答复读的队列深度（`TxQueue::gate_len`）不再取 lanes 锁：`len` 与 `parked_len` 在每次释放锁时
    写入一个原子镜像，inbox 部分仍读实时的 `staged`；drain 先把批次加进镜像再从 `staged` 减去，所以
    读数在无人持锁时与持锁读数完全相同，有人持锁时是上一次释放时的值（陈旧至多一次持锁），drain
    永远不会被少算。`gate_len_locked` 保留原读法供测试对照。
  - 剪枝一遍完成（`TxQueue::prune_block`）：块的 (sender, nonce) 按连续段折叠（锁外）、lane 头已高于
    已挖 nonce 时不 split、taken 列表一遍按段拆分、帧清扫只删死帧自己的 `by_first` 项、by-hash 索引
    按分片一次写锁（大批量在队列自己的小池上并行）、移出的 `Arc` 全部在锁外交给队列的释放线程
    `n42-queue-free`（通道满四块时就地释放）。单元测试（40 万深、20 万一块）：三次调用 69-76 ms，
    一遍 5-10 ms。`remove_mined_batch` 与 `forget_hashes` 共用同一实现。
  - 5 s 的 `ingest` 一行新增 lanes 锁与 drain 的计时：`lock_holds`、`lock_duty_pct`、`lock_hold_max_us`、
    `lock_hold_max_at`（最长持锁的调用位置）、`lock_wait_max_us`、`lock_wait_us`、`drains`、`drain_txs`、
    `drain_us_mean`、`drain_us_max`（`n42_tx_queue::take_lock_stats`，每行一个区间）。

## 封块链：预先选帧、整帧取出、限时 drain 与只带布局的紧凑应答（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 12 节。四个开关默认全关；关闭时行为与以前相同（测试覆盖）。
- `N42_TX_QUEUE_DRAIN_CHUNK=<n>`（默认 0 = 一次持锁；代码在 `crates/n42/tx-queue/src/lib.rs`
  `TxQueue::drain_now`/`drain_chunked`）：drainer 不持 lanes 锁取走 inbox（批次计入新的 `in_hand`，闸门照读），
  在锁下放进 `Inner::pending_drain`，然后每次持锁最多插入 n 笔、两次之间释放锁；插入顺序与一次持锁的
  drain 完全相同，批次的帧在插入最后一笔的那次持锁里建索引。其他任何 drain（构建开始、剪枝）先把剩余
  部分插完再处理 inbox，所以 lanes 看到的永远是 inbox 的顺序；深度镜像计入剩余部分，闸门不会少算。
  建议 8192（单元测试：每次持锁约 0.4 ms，一次持锁的 drain 约 1 ms/17,500 笔）。`ingest` 行新增
  `drain_chunks`、`drain_chunk_max_txs`、`drain_finished`。
- `N42_PLAN_AHEAD=1`（默认关；代码在 `crates/n42/tx-queue/src/lib.rs` `Prepared`、`prepare_next_plan`、
  `frames_for_build_ahead`）：帧构建在自己的选帧之后，由应用 take 的那个线程立即为下一个构建预先选帧
  （在当前构建 take 之后的 lanes 上，算法与现场选帧相同），其帧移出 lanes 存放在 `Inner::prepared`。下一个
  帧构建只有在以下条件全部成立时才用它：其间没有别的构建开始；上一构建的 take 被 hand-off 整个作为一个
  自建块已挖而遗忘，且该块（`hold_own_block` 给出的哈希）就是新父块；上一 take 没有剩余；gas 够；它涉及的
  每个 sender 链上都没挖到它的 nonce、lane 里也没有比它更低的 nonce。否则还回 lanes（链已挖的除外）后现场
  选帧；规范剪枝挖到其中 nonce 时立即作废。没有截断帧且 gas 有余时用其后到达的帧补足。构建阶段行新增
  `plan_ahead`（0 现场/1 预选/2 预选+补足）、`plan_age_us`、`plan_prep_us`、`plan_topup_txs`、
  `plan_discard`；`ingest` 行新增 `plan_discards`（按原因计数）。
- `N42_QUEUE_OFFLOCK=1`（默认关；代码在 `crates/n42/tx-queue/src/lib.rs` `queue_offlock`、`Inner::lanes_gen`、
  `prepare_next_offlock`、`remove_mined_offlock`、`forget_mined_parallel_offlock`、`settle_offlock`；测试在
  `offlock_tests.rs`）：把队列锁下的重活移出锁或拆成短持锁，结果与一次持锁相同。预选帧：第一次持锁里选帧，
  take 只记下不移出 lanes；锁外按 sender 归并成连续 nonce 段；第二次持锁只在 `lanes_gen` 未变时每个 sender
  一次 split 取出并存为 `Prepared`，否则什么都不做、重试一次、再退回一次持锁的路径。`lanes_gen` 由每次
  `lock_inner` 和非空的 settle 增加；只 drain、只读或不碰 lanes 的持锁（drainer、hand-off 的整块遗忘、
  `hold_own_block`、深度读数）用 `lock_inner_quiet`，不增加。规范剪枝：先一次持锁 drain、登记
  `Inner::pruning`（期间 verdict 拒绝含被剪 nonce 的预选计划）并作废相交的预选计划，再每 256 个 sender 一次
  持锁 split lanes，最后一次持锁再查预选计划、切分 taken 列表，然后每 32 帧一次持锁清扫帧索引、最后压缩一次；
  两次持锁之间释放锁并 yield。hand-off 的 `forget_mined_*`：短持锁取出 taken 列表，锁外比对/fold/partition，
  再短持锁放回未挖部分（期间若已开始新构建，则按该构建开头的方式还回 lanes）。帧构建记下的 take 由 settle
  线程锁外归并、一次短持锁按 sender split 应用（若仍是原来那批）；开关打开时 drainer 的持锁不再先 settle。
  锁采样器照常计每次持锁；`take_offlock_stats()` 给出提交被拒（重试）与退回次数。
- `N42_PULL_BY_FRAMES=1`（默认关；代码在 `crates/n42/engine-types/src/frame_blocks.rs` `select`/`take_bulk`
  与 `payload.rs`）：帧构建在并行步骤与 puller 都开启、且 sender 不是待验证的声明时，用
  `QueueBest::take_frame_segments` 整帧取出全部计划帧，在 build 池上并行复制每帧切片的 `Arc`，构建拿着这个
  向量直接开始并行步骤，不启动 puller 线程（迭代器留在构建线程上处理拒绝与归还）。候选交易与顺序不变。
  阶段行新增 `pull_bulk_txs`、`pull_bulk_us`（计入 `start_best_ms`，`par_pull_ms` 随之约为 0）。
- `N42_ANSWER_LAYOUT_ONLY=1`（默认关；代码在 `crates/n42/h2-execution/src/{driver,raw_engine}.rs`、
  `h2-el-rpc/src/engine.rs` 与 `bin/n42/src/payload_serve.rs`；隐含 `N42_TAKE_COMPACT=1`，且仅在
  `N42_FRAME_BLOCKS=1` 时生效）：提议者在 build-on-own 请求末尾加标记，执行层在块的 frame layout 非空且
  总和等于交易数时，COMPACT_BUILT 应答省略交易哈希列表（200,000 笔约 6.4 MB），也不计算哈希向量；旧执行层
  忽略标记照常带哈希，未按帧对齐的块也照常带哈希，解码只在布局覆盖整块时接受空列表。验证者之间交换的
  紧凑块体逐字节不变（测试覆盖）。执行层的 "built ahead" 行与验证者的 "proposal sent" 行新增
  `answer_layout_only`。

## E=1 执行与 QMDB 根的界：两个开关与新的观测字段（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 13 节（基准 `crates/n42/engine-types/tests/e1_bound_bench.rs`）。两个开关默认关；
关闭时行为与以前相同（测试覆盖）。
- `N42_QMDB_PARALLEL_WRITES=1`（默认关；代码在 `crates/n42/twig-core/src/qmdb_compat.rs`
  `QmdbCompatTree::parallel_writes`）：块 apply 的三项结构写入——undo 记录的追加 key、追加槽位的 twig 叶子与
  active 位、entry store 的追加——互不相交，在 worker 池上并行执行，各自仍按操作顺序写；先按顺序建好追加
  涉及的 twig，范围内有被驱逐的 twig 时退回串行写入。树、undo 记录、游标、快照与 entry 文件与串行写入相同
  （`parallel_writes_equal_the_serial_ones`）。基准（19 万操作、201 万条目、entry 文件模式、16 线程）：writes
  7.1-7.4 → 5.0-5.2 ms，`compute_operations` 20.4 → 18.4 ms。
- `N42_VIEW_JOURNAL_FILTER=1`（默认关；代码在 `crates/n42/qmdb-reth/src/read_view.rs` `JournalData`）：QMDB 读视图
  为每个块的 journal 建一个 split-block 过滤器（复用 `overlay_filter::SplitBloom`）；读者落后于视图头（持久化
  批次期间）或遇到正在建索引的块时，跳过未改动其 key 的 journal 的二分查找。过滤器没有假阴性，答案不变
  （`journal_filters_change_no_answer`）。基准：每多走一个 journal，视图读多 200-300 ns；4 个 journal 时执行
  11.4 → 16.1 ms，开过滤器后 12.4 ms。过滤器在 `advance`（持久化路径）上串行构建，每块约 1-2 ms。
- 恒开（纯观测或结果相同）：块 delta 的退役槽位排序改在 worker 池上（`qmdb-state` `delta_of_applied`，
  2.4 → 1.0-1.6 ms，顺序相同）。seal-first 阶段行新增 `batch_wall_sum_us`、`batch_cpu_sum_us`、`batch_minflt`、
  `batch_vcsw`、`batch_ivcsw`（每个 batch 线程的 `getrusage(RUSAGE_THREAD)` 差值求和：离开 CPU 的时间是缺页、
  阻塞还是被抢占）；`root_sort_us`、`root_leaves_us`、`root_retire_us`、`root_writes_us`、`root_index_us`、
  `root_rehash_us`、`root_note_us`、`root_delta_us`、`root_apply_total_us`（QMDB 根按阶段）；
  `view_journal_reads`、`view_journal_searches`、`view_journal_skips`（视图读走过的 journal，进程范围，每线程
  每 4096 次读汇总一次）。

## E=1 batch 离开 CPU 的去处：一个开关与新的观测字段（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 14 节。loop341 的日志显示 batch 离开 CPU 的时间几乎全部在输出分片的交接
（`OutputShards::add`）里：每块 `shard_append_ms` 251 ms 对离开 CPU 227 ms（P，1,453 块 r = 0.99；T48 541 对 520）。
- `N42_LIVE_INDEX_DEFER=1`（默认关；只在 `N42_OUTPUT_INDEX_LIVE=1` 下起作用；代码在
  `crates/n42/engine-types/src/output_shards.rs` `enter_live` / `freeze_live`）：batch 交接时，轮转一遍和再试一次
  都拿不到锁的分片不再阻塞等待，而是记在该 batch 上，由 freeze 在汇总冲突之前按 batch 编号补录（规则与交接
  时相同）。产出的索引、冲突账户与保留的 revert 与直接 graft 相同（`tests/output_shards.rs`
  `a_live_index_with_shards_left_to_the_freeze_equals_the_direct_graft`，1/16/64 分片、正序/倒序、并发）。
  代价：补录的插入移到 freeze（seal 之后、根之前）。
- 恒开（纯观测）：seal-first 阶段行新增 `live_index_defer`、`batch_majflt`（主缺页：文件页读盘）、
  `batch_view_slot_waits` / `batch_view_slot_wait_us`（QMDB 读视图的 reader slot 被 publish 占住）、
  `batch_view_index_waits` / `batch_view_index_wait_us`（offset 索引分片被 advance 的写锁占住）、
  `batch_live_lock_waits` / `batch_live_lock_wait_us` / `batch_live_lock_hold_us` / `batch_live_deferred`（交接的
  分片锁：阻塞次数与时间、持有时间、留给 freeze 的分片数）、`batch_open_sum_us` / `batch_open_max_us`（每个 batch
  打开父状态视图的时间）。锁等待只在 `try_lock` / `try_read` 失败时计时（线程局部计数，无系统调用）；
  `twig-core` `thread_read_waits()`、`qmdb-reth` `ViewLockWaits`、`output_shards::LiveLockCounts`。
- `scripts/fleet7-offcpu.sh`：build 池线程的 off-CPU 剖析（`context-switches` 软件事件 + `--switch-events`，
  无需 root；旁边采样 `/proc/<tid>/wchan`），`--report` 按调用栈汇总离开 CPU 的时间。


## E=1 seal 链上的 freeze 与 QMDB 根的操作编码：两个开关与新的观测字段（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 15 节。纠正：`shard_merge_ms`（52-54 ms）是 leader 在字段发布之后、在自己的
线程上把分片合并成一个 bundle 的耗时，不在 seal 路径上；seal 路径上的是 freeze（`index_ms`：P 4-5 ms，
`N42_LIVE_INDEX_DEFER=1` 时 13 ms——上一节说补录"移到 seal 之后"是错的，它在 seal 之前，所以 D 省下的执行
时间被 freeze 吃掉了）。
- `N42_FREEZE_AFTER_SEAL=1`（默认关；需 `N42_SEAL_AT_EXEC=1`、输出分片、可提前 seal 的块；代码在
  `crates/n42/engine-types/src/payload.rs` `freeze_after_seal`、`output_shards.rs` `OutputShards::freeze_on_thread`）：
  batch 结束时 freeze 在自己的线程上启动，与提交、seal 并行，在 seal 之后 graft 第一次读分片处 join（与 receipts
  任务并行）；不会提前 seal 的块在 withdrawals 检查前 join。冻结结果是同一输入上的同一调用
  （`tests/output_shards.rs` `a_freeze_on_its_own_thread_equals_the_inline_freeze`：各模式、各 deferral，合并的
  bundle、视图、QMDB 操作、hashed post-state、staged 回退都相等）。阶段行新增 `freeze_late`、`seal_to_frozen_us`、
  `freeze_join_wait_us`；开启时 `index_ms` 是 freeze 自己的耗时（不在 seal 路径上）。
- `N42_ROOT_OPS_AHEAD=1`（默认关；输出分片、提前 seal 的块；代码在 `payload.rs` `root_ops_ahead`、
  `qmdb-reth` `changes.rs` `operations_ahead` / `OpsAhead::finish`、`twig-core` `QmdbOps::merge_sorted`）：分片定稿
  （graft 结束）后立即在自己的线程上编码并排序分片账户的 QMDB 叶子操作，与 receipts 和 executor 的 finish 并行；
  seal 之后的根任务只编码 residual 的少量账户并合并进去（替换被 executor 再次修改的分片账户）。操作完全相同
  （`changes.rs` `operations_ahead_finished_equal_the_whole_views`、`tests/output_shards.rs`
  `the_operations_encoded_ahead_equal_the_views`）。阶段行新增 `root_ops_ahead`、`seal_to_ops_ahead_us`、
  `root_ops_ahead_wait_us`、`root_ops_finish_us`。
- 恒开（纯优化）：`twig-core` `QmdbOps` 记住自己已排序（`sort()` 与两个有序集合的合并置位，任何 push 清除），
  forest 的 `compute_operations` 与树的 apply 两次有序性检查不再扫 ~190,000 个键。
- 恒开（纯观测）：seal-first 阶段行新增 leader 合并的时间点与分解 `seal_to_merge_start_us`、`seal_to_merge_end_us`、
  `seal_to_state_ready_us`、`seal_to_complete_us`、`merge_state_us`、`merge_reverts_us`、`merge_append_us`、
  `merge_tail_us`、`merge_threads`、`merge_accounts`、`merge_reverts`；分片路径根任务的 `root_ops_us`、
  `root_ops_encode_us`、`root_ops_concat_us`、`root_ops_sort_us`、`root_compute_us`；apply 的 `root_undo_us`、
  `root_apply_gap_us`。"output shards folded" 行新增 `pending_max`、`pending_us_max`、`drops_max`（freeze 最慢任务
  的补录批数、补录耗时、冲突出现次数）。`crates/n42/engine-types/src/lib.rs` 的 `recursion_limit` 升到 512。

## E=1 seal 路径缩短：计数器 seal、随计划预备的块体、并行度均衡（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 16 节的计划第 1-4 项与 16.2 的判定测试，实现记录见第 17 节。全部开关默认关；
关闭时每条路径与之前相同。
- `N42_SEAL_ON_COUNTERS=1`（`N42_SEAL_ON_COUNTS=1` 同义；需 `N42_SEAL_AT_EXEC=1` 与 prep 中的块体；代码在
  `payload.rs` `seal_on_counters`、`parallel_transfer.rs` `RunCounters` / `execute_for_build_counted`）：每个 batch
  执行时累计自己的交易数、gas 与费用（候选的 tip 在 batch 线程上、转换旁读取，与 prep 同一公式）；全部候选按
  拉取顺序执行完的块直接用这些和与 prep（或计划）中做好的块体 seal，seal 路径上不再有遍历 20 万个 slot 的
  build-pool 任务（16.2 中它总是在 freeze 最慢任务之后才结束）。slot 引用只由 seal 之后的 receipts 任务构建；
  其他块照旧。测试 `seal_on_counters_equals_the_refs_pass`。阶段行新增 `seal_on_counters`、`exec_end_to_seal_us`。
- `N42_FREEZE_POOL=own`（`N42_FREEZE_POOL_THREADS`，默认 16；代码在 `parallel_transfer.rs` `behind_pool`、
  `output_shards.rs` `OutputShards::freeze_on`）：输出分片的 freeze（其任务与释放）、slot 的 receipts 与 slot 释放
  改在自己的线程池（`n42-behind-*`）上跑，不与 build pool 共享：16.2 嵌套窃取推断的判定测试。冻结结果与 build
  pool 上相同（`tests/output_shards.rs` `a_freeze_on_its_own_pool_equals_the_inline_freeze`）。阶段行新增
  `freeze_pool_own`。
- `N42_PLAN_AHEAD_BODY=1`（需 `N42_PLAN_AHEAD=1`、`N42_PULL_BY_FRAMES=1`、`N42_SEAL_ON_COUNTERS=1`；
  `N42_PLAN_AHEAD_BODY_THREADS`，默认 8；代码在 `tx-queue` `set_plan_ahead_hook` / `PreparedBody` /
  `QueueBest::take_prepared_body` / `forget_whole_take`，`frame_blocks.rs` `PreparedBuild` / `note_whole_take`，
  `payload.rs` `make_prepared_build`，`bin/n42/src/payload_serve.rs` 的 hand-off）：队列预备下一块计划时，在自己的
  线程池上同时做好候选（从帧中克隆）、转账键、块体交易/发送者/哈希、按本节点 beneficiary 的发送者分组与空 slot
  数组，随 `Prepared` 计划保存（计划被任何原因丢弃时一起丢弃）；整块使用该计划的构建直接取用，不再克隆、prep、
  分组、分配。以计数器 seal 且来自该批量向量的块被记为"整个 take"，父块的 hand-off 以 O(1)（长度 + 三个点）
  遗忘它，取代 20 万位置的比较。测试：`ahead_tests.rs` `a_prepared_body_is_the_take_of_the_build_on_its_plan`、
  `the_whole_take_hand_off_is_the_compared_one`（各丢弃原因的测试同时断言块体随计划丢弃），
  `payload.rs` `body_made_with_the_plan_equals_body_made_at_start`。阶段行新增 `plan_body`、`plan_body_us`、
  `prep_from_plan`、`exec_prepared_groups`、`exec_prepared_slots`、`exec_partition_us`、`exec_slots_us`、
  `whole_take_noted`。
- `N42_PLAN_AHEAD_WAIT_MS=<ms>`（默认未设 = 0 = 关；需 `N42_PLAN_AHEAD=1`；代码在 `tx-queue` `plan_ahead_wait_ms` /
  `prepare_continuously` / `top_up_prepared` / `wait_for_plan` / `with_plan_ahead_wait`）：下一块的计划在上一块
  take 之后持续预备，不再一次性：没有可用帧时，每有新帧索引就重新计划；计划未满（最后一帧未被截断且还有
  21,000 gas 余量）时就地用新到的帧补足；直到计划满、下一块开始构建或 2 s 上限。帧构建开始时若这样的预备
  仍在进行且计划未满，最多等待该毫秒数。阶段行新增 `plan_wait_us`、`plan_wait_timeout`（等待超时为 true）。
  只作用于非快照路径（`N42_QUEUE_PLAN_SNAPSHOT` 未开）。测试：`ahead_tests.rs`
  `the_continuous_preparation_plans_frames_that_arrive_after_the_take`、
  `a_wait_for_a_plan_that_never_fills_runs_out`、`without_the_switch_a_build_never_waits`。
  `docs/SHARED_EXECUTION_SCOPE.md` 16.4.1。
- `N42_FRAME_SWEEP_AT_TAKE`（默认开；`=0` 恢复旧行为；代码在 `tx-queue` `frames.rs` `FrameIndex::retire` /
  `revive_by_first` / `sweep_retired_into` / `frame_sweep_at_take`，`lib.rs` 各 take 落地处与 `give_back`）：
  整帧被构建或预备计划取走时，在取走那一刻离开活跃帧索引（移到一旁：不再参与到达顺序的遍历，但按 id 与首个
  交易哈希仍可查，供 settle、计划的最低 nonce 与 seal 的帧布局使用），直到链上挖出（prune 的 sweep）或被
  `MAX_FRAMES` 个更新的退役帧挤出；被截断的帧仍在活跃索引里。整份 take 原样还回（放弃的构建、丢弃的预备计划）
  时，其帧按首个交易哈希回到活跃索引的原到达位置；只部分还回的帧留在一旁，其交易在 lane 中无帧，由慢速 puller
  与逐笔检查取用，与以前相同。活跃索引达到 `MAX_FRAMES` 时拒绝新帧（计入 `refused`，交易仍在 lane 中），
  不再逐出最老的仍在队列中的帧。阶段行新增 `start_frames_skipped`、`start_frames_index`、
  `start_frames_swept_at_take`、`start_frames_refused_at_cap`。测试：`ahead_tests.rs`
  `a_taken_frame_leaves_the_index_at_the_take_and_comes_back_with_a_given_up_build`、
  `a_full_index_refuses_a_new_frame_instead_of_evicting_a_live_one`。`docs/SHARED_EXECUTION_SCOPE.md` 16.4.2。
- `N42_BUILD_BATCHES=<n>`（默认 0 = 原调度；代码在 `parallel_transfer.rs` `build_batches` / `Dispatch` /
  `largest_first`）：交易按整个发送者组、候选顺序装成 n 个大小相近的 batch，以 FIFO 从大到小投入 build pool
  （建议 96-128，32 个 worker）。测试 `the_largest_first_packing_keeps_every_sender_run_whole_and_in_order`，
  以及 96/128 个 batch 经输出分片与默认调度相等。阶段行新增 `build_batches`。
- 恒开（纯调度，结果相同）：`built_executions` 的 `put` 把被逐出/替换的条目移出 store 的锁，在
  `n42-built-free` 线程上释放（`seal_remember_ms` 3 ms；测试
  `an_evicted_entry_is_dropped_off_the_lock_and_the_store_is_the_same`）；prep 的 `BodyAhead` 与计划块体带上
  交易哈希，seal 的帧布局直接使用而不再收集 20 万个哈希（`tx_root_ms` 2 ms；阶段行 `seal_hashes_ahead`）。
## E=1 深度 2：投票不等导入槽、更多叠放层、提前合并、分片先于 receipts（不改任何 fork 的 reth crate）:
`docs/SHARED_EXECUTION_SCOPE.md` 第 18 节计划第 1-4 项，实现记录见第 19 节。全部开关默认关；关闭时每条路径与之前相同；
打开时块内容、各种根、bundle、投票以及验证者之间交换的一切都不变。
- `N42_FAR_AHEAD_BLOCKS=<1..8>`（验证者进程；`h2-node` `service.rs` `far_ahead_limit`，默认 1）：执行层 tip 之前多远的块仍直接发送而不被扣留；深度 2 时已投票的块领先 tip 两块，需设为 2，否则扣留会使 `N42_CHECK_BEFORE_SLOT` 失效。
- `N42_BUILT_KEEP=<3..=16>`（执行层进程；`engine-types` `built_executions.rs` `keep()`，默认 3）：领导者自建执行结果（import-once 交接存储）保留的条数；深度 2 + `N42_CHECK_BEFORE_SLOT` + 远超前下验证者导入在封块后 280-400 ms 才到，条目已被淘汰，需调大（每条为一个完整的 20 万笔交易 bundle）。
- `N42_QMDB_RENAME_DEFER=1`（执行层进程；`engine-types` `chain_alias.rs` `rename_defer_enabled()` + `qmdb-reth` `QmdbNodeState::rename_or_defer`，默认关）：自建块交接时把 QMDB 记录从构建哈希改名到封块哈希，若森林锁被下一块的 `compute_operations`（约 30 ms，四分之一的块）占着则入队不等待，由下一个取锁者在访问森林前按序应用；之后开始的任何森林访问都看得到新哈希。代价：入队的改名失败只记 WARN，不再回退到普通导入。交接日志行带 `rename_wait_ms` / `rename_deferred`。
- `N42_QMDB_CANONICAL_DEFER=1`（执行层进程；`qmdb-reth` `node_state.rs` `canonical_defer_env()` / `defer_canonical()` / `settle_canonical()` + `qmdb-state` `forest.rs` `QmdbForest::set_canonical_in_place` / `return_tree`，默认关，配合 `N42_QMDB_COMPUTE_OFFLOCK`）：`on_canonical` 不再等租出的树（loop351 E=1 上它每块约 25 ms 等在 `held_by=tree_lease`，处于 newPayload 应答的串行链上）。树被租出（或 persist cursor 正被后台补写线程持有）且 head 在树尖路径上时，一次不需要树的短持锁（标签 `on_canonical_defer`，在 `TREE_FREE_LABELS` 中）立即移动 head、更新规范块号、按与立即路径相同的 cutoff/读者 keep 剪掉窗口外的记录；树在场时同一持锁内做 twig 修剪，树被租出时修剪记为欠账，由租约归还 `return_tree` 在 pending 归档后执行（下界与“归还后再推进 head”的立即路径相同，逐出的叶树在锁外释放）。delta、entry 文件 sync 与日志追加需要树（entry 文件的写缓冲在树内）和 fsync，交给后台线程 `n42-qmdb-canon`（`settle_canonical`，持 persist cursor、每次持锁内重新读取当前 head，故不会把 head 往回移），其 delta 从已持久化 head 经由所有中间块串起（`take_block_deltas`）。不在树尖路径上的 head（分叉切换）以及尚未写过 checkpoint 时的第一个 head 走原等待路径，`set_canonical_releasing` 先清掉欠账再移动树。树在场且 cursor 空闲时照旧同步持久化。不移动树，故不截断 entry 文件，读视图的 cuts 不变。`offlock_counters().deferred_canonicals` 计数。代价：QMDB 日志相对规范头的滞后由“follower 任务的异步滞后”变为“后台线程的滞后”（通常一次等树的时间）。
- `N42_QMDB_COMPUTE_OFFLOCK=1`（执行层进程；`qmdb-reth` `node_state.rs` `compute_offlock_env()` / `with_leased_root()` + `qmdb-state` `forest.rs` `QmdbForest::lease_tree` / `return_tree` / `TreeLease::compute`，默认关）：`compute_operations` / `insert_block_operations` / `validate_block_operations` 把共享的 twig 树从森林中“租出”，在不持森林锁的情况下计算根（loop351 时单次持锁 33-52 ms）；森林锁只在租出（把树移到父块）和归还（作为 pending 归档并 insert）时短暂持有。租出期间不读树的调用（`root_of`、改名、`head`、读视图的 keep、已持久化块的共享部件 `block_changes_parts`、归还本身，见 `TREE_FREE_LABELS`）不等待；其余调用在 condvar 上等树归还（WARN 行 `held_by=tree_lease`）。树无法被并发移动或截断（所有移动都要经过树）；租出期间父块被改名时按新哈希归档并计数（`renamed_parents`）。租出计算顺带记录本块追加槽位的 entry 文件偏移，块记录的操作改为 `Arc` 共享。`offlock_counters()` 给出计数。
- `N42_QMDB_PERSIST_BATCH=1`（执行层进程；`qmdb-reth` `node_state.rs` `persist_batch_env()` / `persist_batched()`，默认关）：`on_persisted` 对一个持久化批次只取一次森林锁：在同一次持锁内列出每个块的变化并逐块 `raise_floor`、`set_keep_from`，释放后再按序 `view.advance`；遇到 Held / Mismatch / Gap / Invalid 时停在逐块路径会停的位置。与 `N42_QMDB_COMPUTE_OFFLOCK` 同开时，持锁内只克隆共享部件（O(1) 每块，不复制 20 万个 key，也不等租出的树）；缺少部件（锁内计算的块、被回退重放的块、尚未 flush 的记录）时整批退回读树路径并计数（`persist_fallbacks`）。每次持久化记录 `qmdb_lock_wait_ms` / `qmdb_lock_hold_ms` / `qmdb_advance_ms`（DEBUG 每次，INFO 每 64 次累计：`QMDB persist split (running sums)`），两开关关闭时同样输出。
- `N42_HANDOFF_HEAD_MOVE=number`（执行层进程；`bin/n42` `payload_serve.rs` `handoff_head_move()`，默认为头不是父块就移动）：`request::OWN_BLOCK` 交接前把引擎头移到父块的 FCU 只在头的高度 >= 本块高度时才做（树把高度 <= 规范高度的已执行插入当作过时丢弃，只有 TC 后的同高兄弟块需要）；头是祖先时插入照常进树，随后的 header-only `newPayload` 以 `AlreadySeen(Valid)` 回答。父块尚未进树时之后的 FCU 回 `Syncing`（与默认下的头移动相同）。
- `N42_HANDOFF_NO_CLONE=1`（执行层进程；`engine-types` `built_executions.rs` `handoff_no_clone_enabled()`，默认关）：自建块交接时 sealed 存储直接共享交给引擎的已执行块的 `Arc`，不再为它再拷贝一次 20 万笔交易的区块体；给引擎插入用的那次拷贝仍在（handed 存储还持有构建，`Arc::try_unwrap` 失败）。交接日志行带 `clone_ms`（两次拷贝合计）。
- `N42_HANDOFF_MOVE_BODY=1`（执行层进程；`engine-types` `built_executions.rs` `handoff_move_body_enabled()` / `reseal_moving()`，`bin/n42` `payload_serve.rs` `resealed_for_handoff()`，默认关）：自建块交接时先在各存储的锁内把构建的 `Arc` 从构建存储条目（`block` 与 `execution.block`）、handed 列表和 sealed 存储中取出，若交接成为唯一持有者就把区块体与 senders 直接移到 sealed 头下（不拷贝），再把新的 `Arc` 放回所有槽位——构建哈希因此成为 sealed 区块的别名，按构建哈希或按字段查找都得到同一个块；sealed 存储与引擎的 `ExecutedInsert` 共享这个 `Arc`。存储之外仍有持有者（如同时在线程上读它的 build-on-sealed、尚未释放的 payload）时退回拷贝。交接日志行新增 `moved_body=true/false`，`clone_ms` 计量剩下的拷贝。
- `N42_CHECK_AHEAD_UNHELD=1`（验证者进程，默认关；`h2-node` `service.rs` `holds_far_ahead` / `check_ahead_unheld`，`h2-execution` `driver.rs` `check_ahead_admits`）：在 `N42_CHECK_BEFORE_SLOT` 下，远超前的块若带 body、父块已在驱动流水线（导入中或排队）且流水线未满（在途上限 + `N42_CHECK_AHEAD_QUEUE`，默认 2，取值 0..=8），则不再扣留，直接交给驱动排队并立即检查投票；超过上限、无 body 或父块不在流水线的块仍按原逻辑扣留，落后的执行层照样节流领导者。loop351：67% 的视图因领先 2 被扣留，投票延迟中位 30 ms（未扣留 2.4 ms）。
- `N42_CHECK_BEFORE_SLOT=1`（验证者进程；代码在 `h2-execution` `driver.rs` `spawn_check_ahead` / `first_check`、
  `el.rs` `ExecutionLayer::check_only` / `checks_only` / `vouches_for`、`raw_engine.rs` `request::CHECK_ONLY`（10），
  `h2-el-rpc` `engine.rs` `check_only_over_channel`，执行层 `bin/n42/src/payload_serve.rs` `check_only_answer`、
  `import_once.rs` `Registry::is_checked`）：延迟执行下导入槽全占时排队的块，除照旧排队外，立即把封印头部作为
  只检查请求发给执行层；执行层仅当该头部是自己保存的构建（`is_own_build`，与 body 路径答复 CHECKED 的同一检查）
  或 import-once 登记表里已有别的请求对该哈希的检查时，答复一个点名该哈希的 CHECKED 帧，否则答复 ERROR；不导入、
  不保留、不登记。驱动只在 VALID 且点名正是该块时放出投票；导入仍在原队列顺序与槽位内进行，之后导入自己的检查不再
  放出第二次投票。与 `N42_VOTE_BEFORE_SLOT` 不同，执行层一侧不持有任何东西，因此可与 `N42_IMPORT_ONCE=1` 同时使用
  （`N42_VOTE_BEFORE_SLOT` 仍与之互斥，见第 19 节）。验证者 `imported a block` 行新增 `check_ahead_sent`、
  `check_ahead_vouched`、`check_ahead_declined`（累计），大块另有 `check ahead of the import slot` 行（`check_us`：
  块进入队列到答复，即投票放出）；执行层 debug 行 `check-only request`。验证者 `proposal sent` 行（恒开）新增累计的
  `build_starts_seal`、`build_starts_send`、`build_starts_commit`、`build_starts_other`（一前一后规则造成的 send
  起始占比）。测试：`h2-execution` `tests/check_before_slot.rs`，`h2-el-rpc` `tests/compact_channel.rs`
  `a_check_only_answer_vouches_only_for_the_block_asked_about`，`n42` `payload_serve_once_tests`
  `a_check_only_request_vouches_for_a_kept_build_and_nothing_else`。
- `N42_LEADER_LAYERS` 上限 4 -> 8（`direct_build.rs` `leader_layers::DEPTHS`）：层保存在 `leader_layers` 自己的
  队列里（从子块第一次打开起），不受构建存储 `KEEP`（3）约束；`PARENT_OUTPUTS_KEPT` 是 follower 自己的栈，无关。
  E=1 时锚点须已 canonical，落地约晚 4 个周期，42 ms 周期需 6 层。引擎内存树须仍持有锚点
  （`--engine.memory-block-buffer-target`，fleet 默认 6 足够 6 层）。内存计量：`leader_layers::held()`，打开行
  （`state_wait_on` 的拆分）新增 `open_kept_accounts`（保存的各层的账户数，约 260 B/账户）。测试
  `six_kept_layers_read_as_the_engine_after_it_landed_them`。
- `N42_MERGE_AT_SHARDS_READY=1`（`N42_MERGE_POOL_THREADS`，默认 16；代码在 `output_shards.rs`
  `merge_at_shards_ready` / `merge_pool` / `FrozenShards::merged_on`，`payload.rs` 的分片分支）：leader 的分片合并在
  `shards_ready` 时（而不是字段发布之后）在自己的线程池（`n42-merge-*`）上按源 map 并行开始；合并出的 bundle 与单线程
  合并相同（账户、合约、按序 reverts、大小）。`StateReady` 与 `Complete` 仍在字段发布之后（发布写入本块的 QMDB 树，
  引擎插入与持久化要读），只是不再等合并。阶段行新增 `seal_to_shards_ready_us`（恒开）、`merge_early`、
  `merge_join_wait_us`。测试 `tests/output_shards.rs` `the_merge_on_its_own_pool_equals_the_serial_merge`。
- `N42_SHARDS_BEFORE_RECEIPTS=1`（代码在 `output_shards.rs` `shards_before_receipts`，`payload.rs` 的 graft scope 与
  分片分支）：执行结束即 seal、输出留在分片中的块，slot 的 receipts 改在拥有其输入的线程（`n42-receipts-late`）上构建，
  graft scope 只等 freeze 与 `take_cached`，执行器 finish 之后立即登记 `shards_ready`；receipts 在第一次被读处（QMDB
  根旁的 receipts root）并入。子块打开只读分片与残余。阶段行新增 `receipts_late`、`receipts_late_wait_us`。测试
  `a_sharded_parent_opens_the_same_with_or_without_its_receipts`。
- `N42_FREEZE_SPLIT=<k>`（默认 1，最大 8；代码在 `output_shards.rs` `freeze_split` / `heavy_shards` / `sum_split`）：
  live freeze 中工作量（补录批次的地址 + 冲突出现次数）至少 2,048 且不低于均值 1.5 倍的分片（实际即那个重分片），
  按地址第 3-4 字节分成 k 个子区间并行处理（读 live 索引、只写自己的部分，再按单任务顺序求和），最后并回一个分片。
  "output shards folded" 行新增（恒开）`heavy_shard`、`heavy_work`、`split_tasks`。测试
  `tests/output_shards.rs` `a_split_heavy_shard_freezes_as_one_task`。
- `N42_SHARD_MIX=1`（默认关；代码在 `output_shards.rs` `shard_mix` / `address_mix` / `shard_index_with` / `sub_range`）：
  分片布局改读整个地址的 64 位混合（三个字折叠 + splitmix64 收尾）：分片取其高 16 位，early index 的 1024 个部分同一函数，
  `N42_FREEZE_SPLIT` 的子区间取其次 16 位。原布局取地址高 16 位，bench flood 的收款地址（槽号在前 4 字节、小于 2,000,000）
  全落分片 0（loop351 stage y：60/60 块 `heavy_shard=0`，~190k 账户中 ~138k，fold 即这一个任务 18 ms）。布局只决定账户进哪个
  任务与哪张表：索引、冲突求和、合并 bundle、`sort_reverts_by_index` 后的 reverts、所有读取不变（QMDB 操作与 hashed
  post-state 本就排序/按键）。"output shards folded" 行新增 `shard_mix`。测试 `output_shards::shard_mix_tests`
  `the_shard_mix_is_layout_only`（子进程分别以开/关跑 8 种 fold 模式，摘要逐字节相同）、
  `the_mix_is_deterministic_and_spreads_the_flood_shape`。`parallel_transfer.rs` 的 `ShardedGraft::shard_of`、
  `graft_shard_of`、`warm_shard`（各自独立、取首字节）未改。

## HotStuff-2 结算标签（不改任何 fork 的 reth crate）:
- `N42_SETTLEMENT_TAGS=split|legacy`（默认 `split`；代码在 `crates/n42/h2-execution/src/settlement.rs`，
  由 `ExecutionDriver` 的每个 forkchoice 使用）：`latest` = 共识已提交的块；`safe` = 执行已认证的块
  （延迟执行下 N+1 提交即认证 N——N+1 的头携带 N 的执行字段且其法定人数核对过；分叉前提交即认证本块）；
  `finalized` = 已认证且不高于本节点最后持久化块的块。三者只前进、`finalized` ≤ `safe` ≤ `latest`；
  不能证明是 head 祖先的标签以零哈希发送（引擎视为"不变"）。全新链以创世块为下限；重启的节点在第一次
  提交前发零标签，不会把 reth 从磁盘恢复的标签拉回。持久化高度由验证者现有的 50 ms 轮询器读取
  （`n42Engine_inMemoryBlocks` 之外同一 tick 读新增的 `n42Engine_persistedBlock`，
  `bin/n42/src/engine_ext.rs`）；执行层没有该方法时 `finalized` 跟随 `safe` 并警告一次。
  `legacy` 逐字节恢复以前的 head = safe = finalized = 已提交块，用于 A/B；`payload_serve` 在 `split`
  下给兄弟块重提议的 head 回退发零标签。只影响本节点 Engine API / RPC 语义
  （`eth_getBlockByNumber("safe"|"finalized")`），验证者之间交换的内容不变，APoS 路径不变。
  见 `docs/PHASE_D_DEFERRED_EXECUTION.md` 17.7。
## 延迟执行深度 `deferredExecutionDepth`（chainspec 仅新增函数，其余不改 fork 的 reth crate）:
- 创世 `config.deferredExecutionDepth`（缺省 1）：门控（`deferredExecutionTime`）之后，块 N 的头携带其本链上
  第 D 代祖先的执行结果（`stateRoot`/`receiptsRoot`/`logsBloom`/`gasUsed`）；D=1 即父块（原语义），D=2 即祖父块，
  块 1..=D 携带创世头自身的四个字段。按哈希（`parent.parent_hash`）取祖先，不查规范链。设计与规则见
  `docs/DEFERRED_DEPTH_2_DESIGN.md`。
- `crates/chainspec/src/qmdb.rs`（fork 的 reth crate，**仅新增**）：`DEFERRED_EXECUTION_DEPTH_KEY`、
  `deferred_execution_depth`（严格解析：只接受整数 1 或 2；字符串、浮点、`null`、0、3 均拒绝；有深度无门控
  拒绝；深度 >1 而门控晚于创世时间戳拒绝）、`check_deferred_execution_depth`（启动时调用，另拒绝本构建尚未
  实现的深度：`SUPPORTED_DEFERRED_EXECUTION_DEPTH`）、`deferred_execution_depth_at`。`bin/n42/src/main.rs` 与
  `h2_validator` 启动即校验，非法值拒绝启动而不是悄悄按 1 运行，并打印深度。
- 规则本体：`crates/n42/h2-consensus/src/deferred_depth.rs`（无 reth 依赖：祖先哈希、结果来源、投票比较、
  `certified_number`）；`engine-types/src/hotstuff_consensus.rs` 的 `ancestor_executed_fields(_or_built)`、
  `ancestor_hash`、`ancestor_result_is_recorded`，`validate_header_against_parent` 按深度比较。
- 出块器：`executed_fields::note_built(sealed, built)`（sealed→built 别名表，16 条；`get`/`wait_for` 经别名回落到
  出块器哈希；只在 D≥2 时于 `build_on_own` 记入），seal 取祖父结果（`carried_fields_for_seal`）；根任务在早期改名
  前等父块字段（`fields_at_seal::file_parent_under_seal_with_barrier`），阶段行新增 `rename_record_waits`、
  `rename_fallbacks`（D=2 健康时应为 0）、`carried_depth`；D≥2 时 gas limit 不低于所携带的 `gasUsed`
  （`gas_limit_over_carried`）。
- 跟随者：投票路等待祖先结果（`wait_for_ancestor_fields`）；可纳入性检查与执行仍读父块输出；根任务对父块树的
  等待不变。容量开关 `N42_PARENT_OUTPUTS_KEPT`（2..=16，缺省 4）；`N42_FOLLOWER_SHARDS_KEPT` 已退役（F6a / I1）。
- 结算：`ExecutionDriver::set_deferred_depth`，D=2 时提交 B 认证 B-2（`safe` = 已提交块的祖父，`finalized`
  仍受持久化高度限制）。
- 测试向量：`crates/n42/n42-testing/testdata/deferred_execution_vectors_d2.json`（7 块 + 兄弟分叉）。
  D=1 链（缺省或显式 1）逐字节不变。
- 基准链 `crates/chainspec/res/genesis/n42_fleet3_bench_d2.json`、`n42_fleet7_bench_d2.json`：D=1 文件的副本，
  `deferredExecutionDepth: 2`，`extraData` 首字节 0xd2（创世哈希、fork digest 与 gossip 主题因此不同）。
  fleet 用 `F7_GENESIS=<该文件>` 选择；`fleet7-bench.sh` 头部打印 `chain : <文件>, deferred execution depth N`，
  `fleet7-verify.py` 输出与 JSON 带 `deferred_depth`。未实现：重启日志（第 6 步，D=2 重启后丢一个出块视图或弃权一次）。

## 混合出块标准 profile 1 的创世/配置层（chainspec 仅新增，其余在 `crates/n42/qmdb-reth`）:
`docs/MIXED_PRODUCTION_STANDARD.md`。创世 `config.n42Profile: 1` 是唯一开关；没有该字段的创世逐字节按以前读取。
- `crates/chainspec/src/qmdb.rs`（fork 的 reth crate，**仅新增**）：`N42_PROFILE_KEY`、`is_profile1`；profile 1 上
  `deferred_execution_time` = 0、深度读 `hotstuff.deferredExecutionDepth`（必填）、`glamsterdam_time` /
  `mobile_anchor_time` = 0、`is_n42_native` 真、`state_scheme` = QMDB、`alt_sig_tx_enabled` /
  `frame_blocks_enabled` 假。`crates/chainspec/src/spec.rs` `from_genesis`：profile 1 上 `amsterdamTime` 不调度
  reth 自己的 Amsterdam（AM1：它指 gov5 的 Glamsterdam 规则集）。
- `crates/n42/qmdb-reth/src/profile1.rs`：封闭键表（`config`、`hotstuff`、`committeePool`、validator）、旧激活字段
  拒绝、必填与取值检查、`Profile1Config`（`HotStuffGenesisConfig::profile1()`）、环境变量/命令行拒绝表
  （`refuse_process_overrides`，`n42` 与 `h2_validator` 启动时调用）。`check_genesis` 调用 `profile1()`。
- 启动白名单（2026-11-30，`feat/p1-env-allowlist`）：profile 1 上按 exec 时的环境（`ExecEnv::capture()`，`main`
  第一句）检查：`N42_*` 只允许 `N42_SYNC_ANCHOR=enforce`、`N42_SETTLEMENT_TAGS=split`、`N42_H2_IDENTIFY_PRIVATE=1`，
  `TWIG_NO_SIMD` 只允许 `1`，`RETH_*`、`LD_PRELOAD`、`CONSENSUS_SIGNER_PRIVATE_KEY` 拒绝，`MALLOC_CONF` 只允许二进制
  自己重启时设的形式；`N42_PROFILE` 在应用前拒绝。`n42 node` 另拒 `--debug.*`、`--dev*`、`--ethstats`、三个
  `--engine.*` 开关和 `--http.api`/`--ws.api` 中的 admin/debug/trace/all；`h2_validator` 另拒 `--bls-key`、字面
  `--node-key`、`--el-ingest`、`--direct-block-push`、`--body-port-offset`、`--test-equivocate`
  （`crates/n42/h2-node/src/p1_args.rs`）。**行为变更（所有链）**：`h2_validator` 不带 `--chain` 的启动
  （`--chain-id/--genesis/--validators`）一律拒绝，因为它无法判断链是否为 profile 1。`TWIG_NO_SIMD` 只在值恰为 `1`
  时选标量内核（以前 `true`/`yes` 也算）。拒绝信息只给变量或参数名，不给值。
- 浏览器节点 `n42 node --n42.explorer-node`（默认关，`crates/n42/qmdb-reth/src/explorer_node.rs`、
  `bin/n42/src/explorer_node.rs`）：profile 1 上没有验证者密钥的执行层可以提供 `debug`（只读方法）和 `trace`；`admin`/`all`
  仍拒绝，HTTP/WS 只能是回环地址，不建块、不提议，成员目录拒绝启动，只接受 `h2_validator --observer`
  （`n42Engine_nodeRole`，观察者每 2 秒声明一次，10 秒有效；一个执行层只配一个验证者，观察者用新目录）。观察者自己的密钥放在执行层目录旁边以外的地方。
- 奖励显示（`bin/n42/src/reward_rpc.rs`）：HotStuff 链的公开 RPC 中 `eth_getBlockByNumber/Hash` 的 withdrawals 序号为
  2 x 高度 + 位置；区块、存储、认证端口不变。
- 草案创世 `crates/chainspec/res/genesis/n42_profile1_draft.json`（DRAFT，权威文件由 gov5 发布）；拒绝用例
  `crates/n42/qmdb-reth/testdata/profile1/`。

## E=1 多密钥：投票批量验证、quorum 等待规则、gossip 离开共识循环、投票直达 leader（不改任何 fork 的 reth crate）:
`docs/E1_MANY_KEYS.md` 第 6 节（审计见第 1 节）。四个开关默认全关；关闭时行为与以前相同，线上字节不变。
- `N42_VOTE_AGGREGATE_VERIFY=1`（验证者进程；`h2-primitives` `bls/verify.rs` `verify_same_message_batch` /
  `verify_same_message_with_fallback`，`h2-consensus` `protocol/vote_batch.rs` `queue_vote` / `flush_votes` /
  `settle_voters_seen`，`h2-node` `service.rs` `accept_envelope` 与 `drain_transport` 末尾）：leader 把当前视图的
  R1/R2 投票按签名消息分组，在一次 transport drain 结束时、且该组能让收集器达到 quorum 时，用一次随机系数的同消息
  批量验证（消息只哈希到 G2 一次，一次配对检查；每个签名单独做 G2 子群检查）；批失败时逐个验证找出坏票、保留好票
  （每票至多单独验证一次，代价上界 = 今天的逐票验证 + 每组每次 drain 一个批）。PrepareQC 之后与视图过后的 R1 票不
  验证，暂存（每视图至多 2N 条），只在等待规则需要时（`settle_voters_seen`）按需批量验证；CommitQC 之后的 R2 票仍按
  视图不符丢弃。leader 的 `block committed!` 计时行（恒开）新增 `verify_us`、`verify_n`、`verify_batches`、
  `verify_fallbacks`（逐票路径同样计数）。测试：批量与逐票结果及 PrepareQC/Decide 线上字节相同；20 票中 1 张坏票
  被拒、19 张接受；回退上界 1+n；66 签名 4.4 ms 对逐票 41 ms（`same_message_batch_timing`，ignored）。
- `N42_STRAGGLER_RULE=quorum`（需 `F7_STRAGGLER_GRACE_MS` > 0；`h2-node` `straggler.rs`、`service.rs`
  `quorum_straggler_defers`）：leader 只等（1）交接前不超过 2 个视图时、尚未在上一视图出现的下一任 leader，
  （2）最后一票早于 view-2 的投票者；每次等待上限 min(grace, 2×最近 16 个提交间隔的中位数)；等待超时的落后者被放弃，
  直到它重新回到 2 个块以内。未设置时等待规则逐字节不变（只在批量验证开启时先结算暂存票）。`proposal sent` 行
  （恒开）新增 `straggler_waits`（累计被推迟的提案数）与 `straggler_wait_us`（本提案被推迟的时长）。
- `N42_GOSSIP_OFF_LOOP=1`（验证者进程；`h2-net` `pump.rs`、`transport.rs` `H2V4Transport::with_keypair_off_loop`，
  `h2_validator.rs`）：swarm 在自己的 tokio 任务上轮询；入站事件解码后经有界通道（4096，背压不丢弃，FIFO 保序）交给
  共识循环，发布经第二个有界通道（1024，满时报暂时性的 `AllQueuesFull`，服务已有重试），请求/应答/推送经无界命令
  通道；GossipSub 参数与线上字节不变。计时行（leader 与 follower）新增 `inbound_queue_max`、`gossip_poll_us`。
- `N42_VOTE_TRANSPORT=direct|both|gossip`（缺省 gossip；`h2-net` `rpc.rs` `VOTE_PROTOCOL` = `/n42/vote/1`、
  `h2-consensus` `protocol/vote_hello.rs`、`h2-node` `direct_votes.rs`）：投票经新的 request-response 协议直接发给
  该视图 leader（载荷就是投票原本的 gossip 字节；tag 1 hello、2 native、3 v4 envelope）；leader 的 peer id 来自连接时
  的 hello（验证者索引 + 共识 BLS 密钥对 前缀‖创世哈希‖peer id 的签名），未知时退回 gossip。`both` 两路都发；
  `gossip` 不发 hello、不发任何新东西。leader 按 (轮次, 视图, 投票者, 签名) 去重，伪造票不能顶替真票。gov5 不支持
  该协议，混合舰队必须用 `gossip` 或 `both`。

## 其他 N42 独有模块:
- `crates/n42/clique/` - APoS 共识实现
- `crates/n42/primitives/` - beacon 链原语
- `crates/n42/engine-types/` - 引擎类型
- `crates/n42/engine-primitives/` - 引擎原语
- `crates/n42/consensus-client/` - 共识客户端
- `crates/n42/mobile-sdk/` - 移动端 SDK
- `crates/n42/merkle_db_rs/` - Merkle DB
- `crates/n42/pubsub-mem/` - 内存 pub/sub
- `crates/n42/alloy-rpc-types-engine/` - RPC 类型
- `crates/n42/alloy-rpc-types-beacon/` - Beacon RPC 类型
- `crates/ethereum/hardforks/` - N42 特定硬分叉

## 手机验证 v3（gov5 `/mobileverify`，2026-11-02；除 fork 的 alloy 外不改任何 fork 的 reth crate）
### 定制文件:
- `crates/n42/mobileverify/` - **N42独有**新 crate `n42-mobileverify`：gov5 `internal/mobileverify` 的 Rust 实现——注册表与 BMT 累加器、快照导出、PoP/PoW、StreamPacket V2 及 gov5 header/交易编解码、collector 与 cohort 证书、hyper 1.x 路由（路由、状态码、错误体与 gov5 `httpserver.go` 一致；新增回环 `PUT /mobileverify/packet` 与过载时的 `503 busy`）；`Service::set_on_ingest` 在回环收到新 packet 时回调。字节契约见 `testdata/` 中 gov5 的 `cross_client_v1` fixtures
- `crates/n42/h2-node/src/mobile.rs` - **N42独有**：验证者侧接线——`CommittedHead`（按提交推进的 head）、每 45 s 的注册表 epoch 提交（日志 `registry epoch committed`，持久化到 `<datadir>/mobileverify/registry.bin`，启动时导入）、gossip 中继（packet 校验 header 哈希后缓存，注册校验 PoP 后接纳，均不重发）、本节点注册与回环 packet 发布到 fleet（同 gov5 `PublishLocal`）
- `crates/n42/h2-node/examples/h2_validator.rs` - 新参数 `--mobileverify.http/.pow-bits/.packet-window/.collect-window-sec/.cert-blocks`；leader 的 payload attributes 带上注册表根；**旧的 `--mobile`（n42-mobile-service JSON-RPC）已移除**，n42-h2-node 不再依赖 n42-mobile-service
- `crates/n42/h2-net/src/transport.rs` - gov5 的两个话题 `/n42/<fork digest>/mobileverify_{packet,registration}/ssz_snappy`（载荷为原始字节，后缀名不代表压缩）；`TransportConfig::with_mobileverify`（默认关）、`MobileTopic`、`TransportEvent::MobilePacket/MobileRegistration`、`publish_mobile`
- `crates/n42/alloy-rpc-types-engine`（fork 的 alloy）- `PayloadAttributes` 新增 `mobile_registry_root: Option<B256>`（serde 默认、为空时不序列化，旧调用方不受影响）
- `crates/n42/engine-types/src/assembler.rs` / `payload.rs` - 组装器把 attributes 中的根写入 `N42Header.mobile_registry_root`：仅在 MobileAnchor 闸门（`mobileAnchorTime` 与 Glamsterdam 同时激活，`mobile_registry_root_in_header_at`）下写入，闸门内缺根则拒绝出块，闸门外忽略；raw engine 尾部新增 tag 5
- `scripts/devnet-fleet.sh` - `MOBILEVERIFY=1`（验证者 i 监听 `127.0.0.1:2101<i>`，gov5 成员 `:21020`）、`PACKETD=<gov5 mobileverify-packetd>`（在验证者 0 旁运行 packet sidecar）；执行层 RPC 开放 `eth,net,web3,debug`

### 说明:
- 规范、分阶段计划与 devnet 验证记录：`docs/MOBILEVERIFY_V3_PARITY.md`；跨客户端规则：`docs/N42_26_PORT.md`“Mobile verification”
- 证书只在设备提交的节点上产生；各节点按自己的计时器提交 epoch，注册跨 epoch 边界时索引可能不一致（gov5 亦然）

## h2-net GossipSub 本地队列上限（环境变量）

- `crates/n42/h2-net/src/config.rs`：`N42_GOSSIP_HANDLER_QUEUE`（`connection_handler_queue_len`，每个 peer 发送队列的消息条数，默认 5000）
  与 `N42_GOSSIP_MAX_IHAVE`（本版 libp2p-gossipsub 0.50 没有 `max_ihave_length`，对应的是 `max_control_messages_sent`，
  即单个 IHAVE/IWANT 的 id 上限，默认 5000）。两者都只是本地内存上限，不改变线上协议；未设置、无法解析或为 0 时保持默认值。
  启动时打印一行 `gossipsub local queue bounds`。`flood_publish`、mesh 参数不变。
- 队列深度在不修改库的前提下无法取得（只有开启 `metrics` feature 的 prometheus 直方图，没有最大值或事件），
  因此验证者的 timing 行没有 `gossip_queue_max`。

## chain-state：精简的规范链通知（vendored `reth-chain-state` v2.7.0，`N42_CANON_NOTIFY_LEAN`）

- `crates/chain-state` 自 2026-10-09 起 vendored（工作区成员，并在 `[patch.'https://github.com/paradigmxyz/reth.git']`
  中覆盖 git 源）；首个提交与上游 v2.7.0 逐字节相同。
- `crates/chain-state/src/in_memory.rs` `n42_canon_notify_lean()` / `NewCanonicalChain::blocks_to_chain_with`：
  `N42_CANON_NOTIFY_LEAN=1`（默认关闭，只读一次）时，`CanonStateNotification` 里的 `Chain` 只带区块、trie 数据句柄
  和 BAL，`ExecutionOutcome` 为空（`first_block` 正确），不再深拷贝每个块的收据和 BundleState、也不再逐块 `extend`。
  测量依据：loop351 stage k（E=1、20 万笔转账的块），引擎树线程 59% 的时间花在 `on_canonical_chain_update`，每个规范化的块 23 ms。
- 仅限 bench：交易池维护任务拿不到 changed accounts（已打包交易仍会移除，发送者的 nonce/余额只在其新交易验证时或 drift 时刷新），
  payload 生成器的预缓存为空，RPC 块/收据缓存和 fee history 缓存不再从通知填充（回退到 provider 读取），
  `logs` 与收据 pubsub 不再推送。`newHeads`、交易队列剪枝、QMDB/引擎头跟随者只读区块与交易，不受影响。

## E=1 40 ms 周期：提前构建闸门与增量输出（不改任何 fork 的 reth crate）
- `N42_BUILD_AHEAD_GATE=seal|qc|send`（默认 `send`，即今天的规则；代码在 `crates/n42/h2-el-rpc/src/engine.rs`
  `AheadGate` / `chain_start_decision` / `ChainState::next` / `abandon_branch`）：`seal` 时，槽里尚未被提案取走的
  链式构建 N-1 一旦 seal，N 立即开始，排在槽后的第二个位置（`next`）；N-1 被取走时 N 进入槽。"永不领先两个"从 seal
  算起：N-1 仍未取走时 N 的 seal 不再启动 N+1（`N42_BUILD_AHEAD_AT_SEAL=1` 下延到 N-1 被取走时，否则丢弃），所以至多
  一个未 seal 的构建在途。N-1 被丢弃（父块不符、分支放弃、执行层什么也没产出）时，N 随之取出并像被丢弃的链式构建一样
  等它结束（`drain_orphan`，日志 "the build it stood on was discarded"）。`qc` 被接受但等同 `send`（区块在自身提案之前
  没有 QC）。依据：loop351 D2S12P35T64X7DRc 中 16-17% 的构建在等上一提案的发送，这些块周期约 70 ms，把均值从 44 抬到
  50.3 ms。叠放层（`N42_LEADER_LAYERS>=2`）下才有意义：N 的祖父块此时也未落地。测试 `engine::ahead_gate_tests`。
- `N42_OUTPUT_INCREMENTAL=1`（默认关；需要 `N42_OUTPUT_INDEX_LIVE=1`、`N42_FREEZE_AFTER_SEAL=1`；代码在
  `crates/n42/engine-types/src/output_shards.rs` `output_incremental` / `EarlyOutput` / `OutputShards::early_view` /
  `freeze_on_thread_early` / `FrozenShards::early` / `read_account` / `take_out` / `IndexedBatch::removed`，`payload.rs`
  的 graft scope 与 "behind the seal" 的分片分支）：freeze 线程先交出一个早期输出（共享各批次的 map、复制 live 索引、
  按分片列出延后的批次），builder 用它提交缓存账户的增量、完成执行器、立即以早期输出登记 `shards_ready`（子块的打开
  从这里开始），然后才 join freeze，并把冻结后的索引集（交出同样的缓存账户）重新登记给之后的读者。早期读取把写过该地址
  的批次求和（与 freeze 相同的规则，只要求和不饱和——冻结集自身的任意批次顺序已依赖这一点）。共享的 map 不能删去冲突
  账户，冻结集改为按批次记录 `removed`，view / merge / into_staged 均跳过它们；默认模式下 map 独占，行为不变。
  阶段行新增 `output_incremental`、`seal_to_shards_final_us`；`seal_to_shards_ready_us` 记录早期登记的时刻。测试
  `output_shards::incremental_tests`、`direct_build::tests::a_parent_filed_on_its_early_output_opens_as_on_its_frozen_set`。

## node-builder：QMDB 链上的状态遮蔽后缀与哈希状态前沿恢复（vendored `reth-node-builder`）

reth 2.7 把 `num_state_masking_blocks` 默认值改为 30，持久化会让哈希状态/trie 前沿（`Finish` 检查点的
`partial_state_trie`）落后数据库头最多 30 个块；SIGKILL 后重启，上游会通过 `MerkleStage::new_unwind(true)` 把整个数据库
回滚到该前沿并校验 Merkle-Patricia 根，而 QMDB 链的区块头里是 QMDB 根，校验永远无法通过。改动均为增量：

- `builder/mod.rs` 的 `effective_tree_config`：QMDB 链（genesis `stateScheme == "qmdb"`）上若配置值大于 0，则强制为 0 并记一行
  `info!`（target `reth::cli`）。`bin/n42/src/main.rs` 的 `N42_HASHED_TABLES=off` 检查在 QMDB 链上不再按配置原值拒绝。
- `launch/common.rs`：`plan_trie_recovery` 决定恢复方式。QMDB 链上前沿落后（只可能来自旧二进制写的数据目录）时返回 `Refuse`，
  启动报错并给出前沿与头的块号，要求重新初始化该成员的执行层（`scripts/fleet7.sh roll <i> --fresh`，或删除数据目录重新同步）。
  不能回滚（Merkle 阶段会校验区块头里没有的 MPT 根，QMDB 森林也无法退到检查点之下），也不能向前修复（存储 v2 下哈希表就是状态，
  被遮蔽区块的状态从未落盘，试过的 `heal_hashed_state_forward` 会导致下一个区块 QMDB 根不匹配，已删除）。MPT 链仍走 `Unwind`。
- 存储层不一致（rocksdb / static file）的回滚流水线在 QMDB 链上禁用 `MerkleUnwind` 与 `MerkleExecute`，保留哈希阶段的回滚。

## 迟到的回滚集：先应答导入，再合并 reverts（`N42_ANSWER_BEFORE_REVERTS`，触及 chain-state 与 provider）
- 新 crate `crates/n42/deferred-reverts`（`n42-deferred-reverts`）：按 `BlockExecutionOutput` 的地址登记"欠着完整回滚集"
  的执行结果（登记表持有该输出，地址不会复用；别人都不再持有时条目被清掉），`resolve` / `complete_in_place` 等待填入。
- `crates/n42/engine-types/src/payload.rs` `spawn_late_reverts` 与两条合并路径（发布之后、以及
  `N42_MERGE_AT_SHARDS_READY` 的 shards-ready 路径）：开关打开（默认关，首次使用时记一行日志）时先只合并账户表
  （`FrozenShards::merged_state_first`），以执行器自己的 reverts 登记 StateReady/Complete，导入随即可以应答；
  分片与 graft 的回滚集在另一线程合并（`FrozenShards::late_reverts`），填入登记项。依据：loop351 af，
  seal 到 state ready 152 ms，其中合并 91 ms（账户 37 + reverts 50）。
- 读 reverts 的地方先解析完整回滚集（等待填入）：`crates/storage/provider/src/providers/n42_persist.rs`
  `N42PlainReverts` / `n42_completed_output`，`database/provider.rs` `save_blocks_inner` 的 plain reverts 与
  `write_state` 的慢路径，`consistent.rs` 六处内存块 changeset 读取；`crates/chain-state/src/in_memory.rs`
  `n42_completed_outcome`（非 lean 通知的拷贝）。未登记的块按原样读取，行为不变。

## 随计划提前预读账户（`N42_PLAN_AHEAD_WARM=<threads>`，默认关）
- `crates/n42/engine-types/src/warm_ahead.rs`（新文件）：计划钩子（`payload.rs` `make_prepared_build`，需
  `N42_PLAN_AHEAD_BODY=1`）在独立线程池 `n42-warm-*`（核心布局 `Set::Background`）上，以正在构建的块 N 所读的状态
  （N 的父块，构建开始时 `note_base` 发布其 opener）读取下一计划的发送者与接收者账户，排除 N 所取计划触及的账户，
  写入 `FrozenWarm`；块 N+1 仅在 N 于执行末尾按该计划整块封装（`note_built`）、N+1 的父块即该块（builder hash）
  且祖父块即读取所用状态时，经 `WarmDb` 使用（`usable`），并在取用时去掉 N 的 beneficiary、提款接收者与系统合约。
  不等待：未读完的分片为空，读穿到原链。`parallel_transfer.rs` 的 `FrozenWarm` 增加 `from_shards` 与命中计数
  （`WarmDb` drop 时累加），`frame_blocks.rs` `PreparedBuild` 增加 `warm_id`。阶段行字段 `warm_ahead_accounts`、
  `warm_ahead_ms`、`warm_ahead_hits`、`warm_ahead_ready`。不触及任何 fork 的 reth crate。说明见
  `docs/BREAKTHROUGH_DESIGN.md` 10.122。

## 构建批次内的预取（`N42_BUILD_MLP=<k>`，默认关）
- `crates/n42/engine-types/src/parallel_transfer.rs` `build_mlp` / `set_build_mlp` / `prefetch_hint`，循环在
  `execute_for_build_opts` 的 `run_batch`：执行第 i 笔前，先转换批次顺序中 k 笔之后的那笔（其池中交易此时读入，
  `(T, TxEnv)` 存于 k + 1 的环中；发送者被跳过的尾部条目直接丢弃），并对其结果槽、以及发送者和接收者在批次自己
  账户表中的条目（`batch_state.rs` `BatchState::prefetch_account`，只读探测加 `prefetcht0`）发出预取提示。
  纯提示，结果不变（测试 `the_build_lookahead_equals_the_plain_build`）；阶段行字段 `par_mlp_k`；上限 256。
  不触及任何 fork 的 reth crate。说明见 `docs/BREAKTHROUGH_DESIGN.md` 10.117 末段。
- 账户预取提示穿过 provider 各层（同一开关）：fork 的 `storage-api` 给 `AccountReader` 与 `EvmStateProvider` 加
  `n42_prefetch_account`（默认空实现，返回是否某层持有该账户；`delegate_provider_impls` 与 EVM 适配器转发），
  `N42StateReader` 加 `prefetch_account`；`provider` 的 memory overlay（过滤器 + bundle 表探测）与 latest provider
  （交给 QMDB reader）实现之；`twig-core` `SharedOffsetIndex::prefetch`（仅 `try_read` 成功时预取桶行，不等待、不计数）、
  `qmdb-reth` `QmdbReadView::prefetch_account`；`engine-types` `ShardLayer` / `CountingStateProvider` 实现、
  `AccountHint` 链（`ReadSetDb`、`WarmDb`、`CountedDb`、`StateProviderDatabase`）与 `BatchState::hint_account`；
  阶段行字段 `par_mlp_hints`。

## engine-tree：链头退回旧的规范块（vendored `reth-engine-tree` v2.12.1，只在以太坊程序打开）

- `crates/engine/tree` 自 2026-12-27 起 vendored（工作区成员，并覆盖 git 源）。除 `sync.rs` 一处外，改动只在
  `TreeConfig::unwind_canonical_header` 打开时生效；默认关闭，`n42` 拒绝打开它的参数，`bin/reth` 默认打开。
- `sync.rs` `on_backfill_sync_finished`（始终生效）：缓存里的块正好接在回填终点上时直接连接；上游会反复下载已执行的链头。
- `forkchoice.rs` `apply_chain_update`：开关不再需要 `always_process_payload_attributes_on_canonical_head`
  （它会连带关掉“不得低于已定稿块”的检查）；退回后同步更新 safe 与 finalized。
- `canonical.rs`：退回按普通重组通知交易池和订阅者，被撤下的块（含只在磁盘上的）仍可找回。
- `download.rs` `LinkedHeaders`（同一开关）：按区间下载时只核对哈希链接与区块体，坏头由树判为 INVALID，不再归咎对端。
- `persist.rs` `finish_disk_reorg`：磁盘上高于新链头的块清完之后才应答。
- `bin/reth` 是独立的以太坊程序：`--chain` 拒绝 N42 的链，`n42` 中会建数据目录的命令拒绝以太坊公网
  （`crates/chainspec/src/qmdb.rs` `is_n42_chain` / `is_ethereum_network`）。

## rpc-eth-api / rpc-eth-types：执行层 API 的标准答复（vendored v2.12.1，只在以太坊程序打开）

- `crates/rpc/{rpc-eth-api,rpc-eth-types}` 自 2026-12-30 起 vendored（只是 patch 目标，不是工作区成员）。改动都在
  `reth_rpc_eth_types::simulate::use_ethereum_answers()` 打开后才生效；默认关闭，只有 `bin/reth` 的 `main` 调用。
- `eth_getStorageValues` 拒绝不含任何槽位的请求；`eth_simulateV1` 拒绝未知的区块覆盖字段和合并后的 difficulty、
  用覆盖的代码替换预编译合约、不校验时仍给出 blob 基础费。测试 `crates/ethereum/node/tests/ethereum_answers.rs`。
- `bin/reth` 另外替换 `debug_getRawTransaction`：没有 `0x` 前缀的哈希答 -32602。
