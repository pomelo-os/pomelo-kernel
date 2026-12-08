# 整合測試清單 (2026-12-08)

這份清單給在另一台主機整合測試的人。這次整合的所有結果都只在 QEMU 驗證過，沒有真機。

## 已驗證 (在本機 QEMU 8.2.2 TCG 重跑)
ARM64 主樹 (pomelo/arm64):
- `./build-arm64.sh` 後執行 `./run-arm64-tests.sh all`: arm64-test 19/19, a53 9/9。
- 使用者測試: `touch pomelo/arm64/utest/ktest.rs; pomelo/tools/arm64-build-utest.sh ktest` 先重建 ktest (它不追蹤被 include 的 ktest_*.rs, 沒重建會出現 25 個假失敗), 再執行 `python3 -I pomelo/tools/arm64-user-test.py --image out/arm64/Image --jobs 3`: 80/80, 3683 項檢查。
- `--jobs` 請 <= 3: m30 網路壓力測試對負載敏感, 約 3% 機率偶發失敗。
- Pi 組 (`run-arm64-tests.sh pi`) 的 sd/sdhost/image 三個案例需要打包裡沒有的 busybox 使用者空間 (build/arm64-user/root), 預期失敗或跳過。

## 未驗證 (只通過編譯, 從未開機)
x86 核心 (pomelo/src): 這次改了 6 個檔案, `./build-kernel.sh` 編譯通過。
- mm/vm.rs, mm/phys.rs: THP-lite (2 MiB 對齊區塊一次取 512 個連續 4 KiB 頁, 不是真正的 PMD 大頁)、madvise HUGEPAGE/NOHUGEPAGE/FREE、檔案映射預讀視窗 64 KiB 到 1 MiB。
- syscall/mod.rs, syscall/mempolicy.rs: move_pages (只查詢, 不搬頁)。
- fs/sysfs.rs, fs/procfs.rs: /sys/kernel/mm/transparent_hugepage/{enabled,...} (預設 madvise), AnonHugePages (固定 0)。
這個打包沒有 x86 測試套件和 initramfs 建置器, 所以沒有改動前後的通過數、洩漏檢查、開機時間。請在完整環境:
1. 先用 pomelo-src 內的 baseline (BASELINE.sha256 / baseline-src.tar.zst) 跑基準, 再跑這個版本, 比較通過數、頁框/堆積洩漏、`starting /init` 時間 (改動不應增加約 1% 以上)。
2. 把 pomelo/user-tests/ 下三個 C 程式 (靜態編譯) 放進客體執行:
   - thp_madvise_test.c: 26 項檢查。原生 Linux 通過 26/0, Pomelo 上沒跑過。
   - gemvbench.c: Q4 類 GEMV 頻寬代理 (不是 token/s)。
   - kvarena.c: KV 區塊配置壓力測試。
3. 特別注意: fork/COW 與 munmap/mprotect 區塊內部分範圍、mlock 的 RLIMIT_MEMLOCK、SMP=4。若有問題, 先把 transparent_hugepage/enabled 設為 never 比較。

## 已知限制與未做
- 沒有任何 token/s 量測 (無模型檔、無 x86 llama.cpp)。
- Pomelo 的 MADV_FREE 是立即丟棄, 不是延遲回收 (Linux 上比 DONTNEED 快約 8 倍)。
- 7B 模型起不來的假設 (未重現): 被 mmap 的檔案頁沒有反向映射, 無法回收 (fs/ramfs.rs evict_clean 只收引用數為 1 的頁, reclaim_if_low 只在系統呼叫進入時跑)。請用大於 RAM 的 mmap 檔案加 /proc/meminfo 驗證。
- 未做: 真正的 2 MiB 頁表項、每節點頁框串列、numa_maps、SMT 感知排程、AMX、大檔無雙重複製讀取。
- ARM64: 編譯器插入的核心 PAC/BTI、MTE 啟用、KPTI、每行程 SSBD prctl、真機驗證皆未做 (見 /proc/hardening 的 not_done)。
- 核心鎖的可擴展性分析還在進行, 尚未併入。
- 效能數字 (QEMU TCG): 系統呼叫指令數比基準多不到 3%, 開機實際時間與基準持平 (84.9 vs 84.7 ms)。
