# Pomelo

Pomelo OS 的核心：以 Rust 從零撰寫、相容 Linux 系統呼叫 ABI 的 x86_64 核心。
目標：現有的 Linux 程式不需修改即可執行，但核心本身以記憶體安全語言實作，並把安全機制設為預設且不可關閉。

授權為 **GPL-2.0-only**（見 `LICENSE`）。核心與原生驅動以 Rust 獨立撰寫，以 Linux 7.3.5 原始碼（GPL-2.0）作為 ABI 與硬體行為的對照，部分驅動依其暫存器序列改寫（各檔案開頭註明）。「驅動宿主」（`user/drvhost`、`user/wifihost` 等）則在隔離的使用者行程中執行**未修改**的 Linux 驅動與 Wi-Fi 堆疊，這部分同樣是 GPL-2.0。

![螢幕主控台](docs/screenshot-console.png)


Hardware buses (see docs/i2c-gpio.md; all UNTESTED ON REAL HARDWARE): ACPI-enumerated I2C clients and HID-over-I2C touchpads, DesignWare I2C/SPI,
GPIO (AMD FCH, Intel Tiger Lake/Cannon Lake pinctrl, libgpiod character device), spidev, AMD FCH SMBus, AML GenericSerialBus/SMBus/GPIO regions.
`make test-i2cgpio` runs the software-model and QEMU checks.

## 建置與執行

```sh
make test        # 建置全部，在 QEMU 開機並跑完整測試套件（成功時顯示 TEST PASSED）
make shell       # 開機進入互動式 busybox shell（Ctrl-A X 離開 QEMU，或在 shell 輸入 exit）
make run MEM=4G  # 同 test，但只顯示輸出、不判定結果
make user-check  # 在主機 Linux 上直接跑同一套測試（驗證測試本身的正確性）
make test-disk   # 掛上 ext2 磁碟映像（virtio-blk）並驗證其內容
make gui         # 開機進入圖形畫面（1024x768 虛擬螢幕 + 鍵盤），以 VNC 127.0.0.1:5901 觀看
make screenshot  # 在 make gui 執行期間，把虛擬螢幕存成 build/screen.png
```

需求：Rust stable（含 `x86_64-unknown-none` target）、gcc 與靜態 glibc、QEMU。
`scripts/qemu.sh` 會先找 PATH 上的 `qemu-system-x86_64`，找不到則使用 `~/.local/qemu-root` 下免 root 解開的版本。

## 目前狀態（階段 1、2 完成；階段 3 的 Shell 與 System Call 已提前到位）

開機後核心解開內嵌的 initramfs、掛成記憶體檔案系統，執行 `/init`（PID 1）。
`make test` 時 `/init` 是測試執行器：逐一 fork/exec 測試程式並比對結束方式，最後由核心檢查「所有行程結束後，實體頁框與核心 heap 完全歸還」。

| 類別 | 內容 |
|------|------|
| Linux ABI | 無 libc 的原始 syscall 程式、靜態 glibc 程式（printf/malloc/TLS/浮點）、static-PIE、mmap/brk 語意 |
| 行程 | `fork`（copy-on-write）、`execve`（ELF 與 `#!` 腳本）、`wait4`、孤兒行程收養、行程群組 |
| 動態連結 | 支援 `PT_INTERP`：未修改的 Ubuntu `ld.so`、`libc.so.6`、`libm.so.6`、`dlopen`；主機的 `/usr/bin/cat` 原檔可直接執行 |
| 執行緒 | glibc pthreads：`clone`、futex（WAIT/WAKE/REQUEUE/bitset、逾時）、TLS、每執行緒訊號遮罩、`pthread_kill`、`exit` 與 `exit_group`、多執行緒下的 `fork`/`execve` |
| Socket 與事件 | Unix domain socket（stream/seqpacket/dgram、`SCM_RIGHTS` 傳遞描述元、`SO_PEERCRED`）；`epoll`、`select`、事件驅動的 `poll`；`eventfd`、`timerfd`、`signalfd`、`inotify` |
| `/proc` | `/proc/self/exe`、`maps`、`stat`、`status`、`fd/`、`meminfo`、`cpuinfo` 等常用項目 |
| 磁碟 | PCI 列舉、virtio-blk、NVMe（讀寫、多命名空間、512/4096 位元組區塊）、AHCI/SATA（讀寫、多埠與多控制器、錯誤後重設連接埠）；區塊裝置共用介面；唯讀 ext2：開機時掛到 `/`，檔案內容延遲載入頁面快取 |
| 掛載 | `mount`/`umount2`：tmpfs 與 ext2/3/4（可讀寫）掛到任意目錄，每個檔案系統有自己的 `st_dev`；跨掛載點 `rename`/`link` 回 `EXDEV`；忙碌偵測（開啟的檔案、工作目錄、執行中的程式、巢狀掛載）；`ro`/`nosuid`/`nodev`/`noexec`、remount；`/proc/mounts`、`statfs`；區塊裝置節點 `/dev/vda`、`/dev/sda`、`/dev/nvme0n1`；`sync`/`fsync`/`syncfs`；寫入先放頁面快取、閒置或超過 16 MiB 時回寫；開機與關機時自動同步並卸載 |
| CPU 與 NUMA | `/proc/cpuinfo` 以 CPUID 如實描述處理器（廠商、型號、品牌字串、Linux 命名的旗標、快取、位址寬度、TSC 頻率）；以 APIC ID 解出 package/die/core/thread 拓樸與 sysfs 快取階層；解析 ACPI SRAT/SLIT 提供 `/sys/devices/system/node`（僅資訊，無 NUMA 配置策略）；`get_mempolicy`/`set_mempolicy`/`mbind` 僅支援預設策略。詳見 [docs/cpu.md](docs/cpu.md) |
| FAT | FAT12/16/32 + VFAT 長檔名（Unicode、CP437 短名、大小寫旗標、數字尾碼）：可讀寫、建立/刪除/改名/截斷/稀疏檔、磁碟滿回 `ENOSPC`、dirty 旗標；以 `fsck.vfat` 與 mtools 驗證（4 種格式）；無 symlink / 硬連結，權限固定（唯讀屬性 ↔ 0444）；測試：`python3 tools/fat-test.py all` |
| 預讀 | 頁面快取順序預讀（視窗最大 64 頁），隨機 4K 讀取比先前快 4.4 倍；效能對照 Linux 見 `<workspace>/fsbench/results.md` |
| PomeloFS | 自有檔案系統（`../pomelofs` crate，`mount -t pomelofs`）：寫時複製 B-tree、extent、子卷、快照（不複製資料）、回滾（保留可還原的備份快照）、reflink 與 `copy_file_range` 共用區塊、加密（ChaCha20-Poly1305，多組密碼，檔名也加密）、每 4K 區塊完整性標籤（未加密預設快速雜湊，可選 SHA-256）、變更索引（給 AI 索引用）、原子提交與當機一致（斷電模擬測試）；掛載選項 `subvol=` `passphrase=` `key=tpm` `rollback=tpm[,bind=1]`；控制 ioctl 建立/列出/刪除快照；主機工具 `pomelofs-tool`（mkfs/fsck/populate/snapshot…）；測試 `python3 tools/pfs-test.py all` |
| TPM 2.0 | TIS（MMIO）驅動；熵混入亂數；開機參數（` -- ` 之前）度量進 PCR 9；NV 計數器防止磁碟被還原成舊狀態；金鑰封存到 PCR（開機參數不同就不釋放）；測試 `python3 tools/tpm-test.py`（需 swtpm） |
| LVM | 開機時自動組裝 LVM2 邏輯卷（線性、條帶化），提供 `/dev/dm-N`、`/dev/mapper/VG-LV`、`/dev/VG/LV`；mirror/RAID/thin/快照類 LV 尚未支援；測試 `python3 tools/lvm-test.py` |
| KVM | `POMELO_ACCEL=kvm`（搭配 `scripts/qemu.sh`）讓所有測試與效能量測改用 KVM 與 `-cpu host`；需要 `kvm` 群組 |
| 網路 | smoltcp 的 IPv4 協定堆疊（`src/net/`）：TCP/UDP/ICMP ping、DHCP、迴路、ARP、`AF_INET` socket（含 `SIOCGIF*`、預設路由 ioctl、`/proc/net/{dev,route}`）、`getitimer`/`setitimer`/`alarm`；未修改的 busybox `ping`/`wget`/`nc`/`udhcpc` 可用。網卡：virtio-net、Intel e1000（82540EM/82545EM/82544GC）、e1000e（82574L）、Realtek RTL8139（皆在 QEMU 驗證，未在實機測過；RTL8168 家族只有暫存器模型測試，見 `src/drivers/r8168.rs`）。沒有 IPv6、`/proc/net/tcp`、netlink。測試：`python3 tools/net-test.py [網卡]`、`make test-nic` |
| RAID | Linux md 軟體 RAID（mdadm 1.x 中繼資料；linear、RAID0/1/10/4/5/6），降級執行與重建；以獨立的 Python 模型與 `mdadm --examine` 驗證；測試：`make test-raid` |
| 音效 | Intel HDA 驅動與 OSS/ALSA 風格介面（`/dev/dsp`、`/dev/snd/*`）；以 QEMU `-audiodev wav` 擷取驗證；測試：`make test-audio` |
| USB | xHCI（`qemu-xhci`、`nec-usb-xhci`，輪詢）、集線器（巢狀與熱插拔）、HID 鍵盤/滑鼠/平板（`/dev/input/eventN` evdev 協定）、Bulk-Only 隨身碟（`/dev/sdX`）、FTDI 序列埠（`/dev/ttyUSB0`）、usbfs 子集（`/dev/bus/usb`）；描述元與 HID 報告 fuzz 無 panic；CDC-ACM 與 SuperSpeed 集線器只有程式碼、未測；測試：`make test-usb` |
| 檔案操作 | 硬連結（`link`/`linkat`，連結數正確）、`copy_file_range`（核心內複製，跨檔案系統搬移不經使用者空間） |
| 中斷 | ACPI（MADT/DMAR/MCFG）；有 I/O APIC 時改用本機 APIC + I/O APIC（計時器、鍵盤、序列埠走中斷），否則退回 8259；`/proc/interrupts` |
| IOMMU | Intel VT-d 與 AMD-Vi（AMD IOMMU）DMA 位址轉換，依 ACPI 的 DMAR／IVRS 表選擇（詳見 docs/iommu.md）：裝置在驅動啟用前一律被擋，啟用後只能碰到核心配給它的 DMA 緩衝區；越界存取被阻擋並記錄 |
| 排程與優先權 | 加權公平排程（虛擬執行時間，Linux 的 nice -20..19 權重表，全域執行佇列維持不變）；`setpriority`/`getpriority`（PRIO_PROCESS／PGRP／USER，每個執行緒各自的 nice，fork／clone／execve 繼承，非 root 只能調高 nice）、`sched_setscheduler`／`sched_setattr` 等（OTHER／BATCH／IDLE；FIFO／RR／DEADLINE 一律拒絕）、`getcpu`、`sched_setaffinity` 立即生效；`/proc/PID/stat` 的 utime／stime／nice／priority、`/proc/PID/task/`、`/proc/stat` 每 CPU 的 user／nice／system／idle、`/proc/loadavg`、`/proc/meminfo` 的 `Cached`；開機參數 `sched=rr` 還原舊的輪流排程。詳見 [docs/scheduler.md](docs/scheduler.md) |
| 電源管理 | CPU 閒置狀態（`hlt`／MWAIT／ACPI `_CST`，保守的閒置調度器）、CPU 調頻驅動（Intel HWP／EIST、AMD CPPC／P-state；僅在實體機上探測，尚未在真實硬體驗證）、`/sys/power/state` 的 `freeze`（suspend-to-idle）與 `mem`（ACPI S3，QEMU/SeaBIOS 測試）、ACPI 嚴重溫度／電池關機；休眠（S4）與裝置執行期電源管理尚未實作。詳見 [docs/power-management.md](docs/power-management.md) |
| 虛擬化（Pomelo 作為主機） | 透過與 Linux KVM 相容的 `/dev/kvm`（同樣的 ioctl 編號、結構與 `kvm_run` 協定）執行客體虛擬機（詳見 docs/virtualization.md）：AMD SVM＋巢狀分頁已在 QEMU/KVM 巢狀虛擬化下測試（實模式、32 位元分頁、64 位元長模式、埠 I/O、MMIO、CPUID、MSR、中斷注入）；Intel VMX＋EPT 的程式已寫好但**從未執行過**；尚無核心內 irqchip／PIT／LAPIC；`kvm=off` 可關閉 |
| 圖形 | bochs-display 顯示驅動（1024x768x32）、螢幕文字主控台（VT100 子集）、PS/2 鍵盤、`/dev/fb0`（fbdev ioctl 與 `mmap`） |
| 記憶體對映 | 頁面快取；檔案 `mmap`（私有 COW 與共享）、`memfd_create`、共享匿名記憶體、`/dev/shm`、`madvise(DONTNEED)` |
| 排程 | 可搶佔的 round-robin（100 Hz）、`nanosleep`、阻塞式 I/O |
| 訊號 | 使用者 handler 遞送與 `rt_sigreturn`、遮罩、`SIG_IGN`、`SIGCHLD`、`SIGPIPE`、`EINTR`、`sigsuspend`、`SA_RESTART`、工作控制（SIGTSTP/SIGSTOP/SIGCONT） |
| 使用者與權限 | uid/gid/groups、`set*id`、檔案擁有者與權限檢查、sticky `/tmp`、`chown`/`chmod`、`kill` 權限、修改時間與 `utimensat` |
| IPC | pipe（阻塞/非阻塞、EOF、EPIPE）、`dup`/`fcntl`、`poll` |
| 檔案系統 | 記憶體檔案系統：檔案、目錄、symlink、rename、unlink-while-open、`getdents`；`/dev/console`、`null`、`zero`、`urandom` |
| ext4 | 可讀寫的 ext2/3/4（`src/fs/ext4/`）：`mkfs.ext4`（e2fsprogs 1.47、Ubuntu 24.04 預設）做的映像可直接掛載，寫入後 `e2fsck -fn` 乾淨。extents（建立、分裂、增長、縮減）、間接區塊、稀疏檔、`metadata_csum`（crc32c）、`flex_bg`、`uninit_bg`、`64bit`、orphan list 與 `orphan_file`、jbd2 日誌**重放**（v1/v2、csum v2/v3、revoke）。拒絕：未知 incompat 功能、`encrypt`、`casefold`、`meta_bg`、`bigalloc`；`inline_data`、外部日誌等只唯讀掛載；損壞的區塊群組不使用並退回唯讀。**沒有崩潰保證**：寫入不經日誌，掛載期間 `s_state` 標為未乾淨，斷電後 Linux 會跑 `e2fsck`（強制殺掉 QEMU 的測試中全部可修復）。不支援 xattr / ACL；htree 目錄只讀，加入項目時轉成線性目錄。測試：`tools/ext4-all.sh`（約 15 分鐘，33 組：14 種格式的讀寫、NVMe/AHCI、唯讀映像、htree、接近寫滿、日誌重放、orphan、崩潰、84 個損壞映像與隨機 fuzz） |
| Shell | 未修改的 Ubuntu 靜態 **busybox**（ash、ls、grep、sed、sort…）；管線、重導向、here-document、背景工作、互動式行編輯 |
| syscall 防護 | 把核心位址、非正規位址、溢位長度傳給 syscall，一律回錯誤；W+X 對映、NULL 頁對映被拒絕 |
| 隔離 | 讀/寫/跳入核心記憶體、執行堆疊上的程式碼、改寫自身程式段、特權指令、直接 I/O port —— 全部被核心終止 |

階段 1、2 的測試曾在 128 MiB / 256 MiB / 2 GiB，以及 `-cpu max` 與 `-cpu qemu64`（無 SMEP/SMAP/RDRAND）下驗證通過；之後新增的 socket、磁碟、圖形只在預設設定（256 MiB、`-cpu max`）跑過。

### 安全設計

- **核心 W^X**：text 唯讀可執行、rodata 唯讀、data/bss/堆疊/direct map 不可執行；核心 text 在 direct map 的別名也是唯讀。
- **使用者 W^X**：任何對映不可同時可寫又可執行（`mmap`/`mprotect`/ELF 載入皆強制）。
- **核心從不直接解參考使用者指標**：一律經 `copy_in`/`copy_out` 檢查 VMA 權限後走核心自己的 direct map，因此 SMAP 永久開啟、程式中沒有任何 `stac`。
- SMEP、SMAP、UMIP、NX、CR0.WP 於開機時啟用；使用者 ASLR（堆疊、mmap、PIE、brk）。
- 頁框配出前一律清零；double free 會被偵測並 panic。
- 每個行程有自己的核心堆疊，上下都是未對映的 guard page；double fault 使用獨立 IST 堆疊。
- `rt_sigreturn` 的 frame 可被使用者偽造，因此還原時不採用 frame 內的 segment selector、RFLAGS 只保留使用者可改的位元、RIP/RSP 必須是正規的使用者位址；回使用者模式前另有最後一道檢查。
- 不提供 `int 0x80` 與 32 位元相容模式；使用者行程沒有任何 I/O port 權限；低於 64 KiB 的位址不可對映。
- 回到使用者模式一律走 `iretq`（暫不使用 SYSRET，避開其非正規 RIP 的歷史漏洞類型）。
- release 版開啟整數溢位檢查；ELF、cpio 與所有來自使用者的長度/位移皆以 checked 運算驗證。
- 無外部 crate 相依：整個可信計算基底都在這個目錄內。

### 已知限制

- 單一 CPU；核心本身不可搶佔（核心態關中斷）。
- 沒有藍牙、Wi-Fi、webcam、紅外線；GPS 只有 USB 序列埠層（FTDI）；沒有 `/sys`、udev、DRM/KMS、IPv6、netlink（Wayland compositor 的下一批前提）。USB 輸入有 evdev，PS/2 與 virtio 輸入尚無。
- 掛載：不支援 bind mount、同一目錄疊多層、`MNT_DETACH`；可寫入的磁碟檔案系統由 `fs/backend.rs` 介面承接，ext4 驅動已接上（見上表；寫入不經日誌）；頁面快取沒有回收機制（只增不減）；寫入前會預留空間，磁碟滿時 `write()` 即回 `ENOSPC`（其他回寫錯誤仍要到回寫時才會發現）。
- 磁碟驅動仍以輪詢完成 I/O（MSI 介面已備好但尚無驅動使用）；沒有背景寫回（資料在 `fsync`、`sync`、卸載與閒置/超過 16 MiB 時才寫）；沒有滑鼠；只支援虛擬機裡的裝置，尚不能在實體機器開機（只有 PVH 開機，沒有 UEFI）。
- IOMMU：只支援單一 VT-d 單元；所有核心驅動共用一個轉換網域（每個裝置獨立網域、中斷重映射、AMD-Vi 已實作但只在 QEMU 驗證，尚未在真實 AMD 硬體測試）；ACPI 表格只讀得到緊接在記憶體尾端的部分。
- 只用一顆 CPU（ACPI 看得到多顆，但尚未啟動其他 CPU）；x2APIC 模式不支援。
- `EPOLLET` 行為是 level-triggered；`flock` 一律成功而不實際上鎖；memfd seal 未實作；`inotify` 只提供部分事件。
- 執行緒：不支援 robust / priority-inheritance futex、`mremap`、`sigaltstack`、每執行緒 CPU 時鐘；futex 的 REQUEUE 路徑已實作但 glibc 2.39 不會用到，尚未被測試覆蓋。
- 使用者模型：行程有 real/effective/saved uid/gid 與附加群組，檔案權限（含 sticky bit）會檢查。尚未支援 setuid 執行檔、capabilities；`SO_PEERCRED` 回報的 uid 仍固定為 0。
- `vfork` 以 `fork` 實作；`sigaltstack` 未實作。工作控制支援停止/繼續、`WUNTRACED`/`WCONTINUED`、Ctrl-Z、背景讀終端機的 SIGTTIN；背景寫終端機不會產生 SIGTTOU。被中斷後重新發出的 `poll`/`select` 逾時會從頭計算。
- 開機根檔案系統（initramfs）只存在記憶體中；時鐘從開機起算、解析度 10 ms。ext4 的區塊配置是「靠近上一個位置」的 first-fit，沒有預先配置或延遲配置；單一檔案上限 256 MiB（頁面快取限制）。
- `poll` 以每 tick 重新檢查的方式等待；主控台輸入以計時器輪詢 UART。
- 核心 heap 耗盡會 panic（尚未對所有配置路徑做失敗處理）。
- 尚未支援 AVX（XSAVE）；只支援 PVH 開機（QEMU `-kernel`），未在實機測過（KVM 下全部測試已通過）。
- 效能：`user/bench_fs.c`（Linux 與 Pomelo 通用）與 `tools/ext4-bench.py`（在 QEMU 裡對 ext4 映像跑）；數字以 KVM 量測為準（TCG 會高估 Pomelo 的優勢）；與 Linux 6.8 的對照見 `fsbench`：PomeloFS 在小檔建立、改名、`copy_file_range` 領先，大檔循序寫入與冷讀仍輸 XFS。

## 圖形桌面（安裝版系統）

安裝映像開機後可直接進入 Pomelo 桌面（pomelo-compositor + 面板 + 應用程式），用 PS/2 或 USB 鍵盤滑鼠操作：

```sh
make desktop-image          # build/pomelo-desktop.img：GPT + ESP + ext4，桌面套件在 <repo>-os-debs-desktop
make test-desktop           # QEMU+OVMF 三種 VirtualBox 類組態（PS/2；PS/2+USB；virtio-vga）的畫面像素檢查
make test-ps2               # PS/2 鍵盤、滑鼠 evdev 測試
# 匯入 VirtualBox（UEFI、SATA）：
qemu-img convert -f raw -O vmdk build/pomelo-desktop.img pomelo.vmdk     # 或 -O vpc -o subformat=fixed 產生 .vhd
```

- 登入帳號 `pomelo` / 密碼 `pomelo`（桌面以此帳號執行；root 密碼也是 `pomelo`）；序列埠主控台仍是文字登入。
- 桌面開關：`/etc/pomelo/desktop.conf` 的 `desktop=off|on|autologin`，或核心命令列 `desktop=off`（只開文字模式）。
  `on` 表示開機不自動啟動，登入後執行 `pomelo-desktop-session ctl start`（`ctl stop` 回到文字主控台）。
- 記錄：`/var/log/pomelo-desktop.log`。合成器當掉會以 1、2、4 秒退避重啟，連續 4 次失敗就放棄並留在文字主控台。
- 套件來源與 `--debs` 可重複指定：`tools/pomelo-install.py --set desktop --debs 目錄A --debs 目錄B`。

## ARM（aarch64）移植：第一階段

`arm64/` 是與 x86_64 kernel 並列的獨立小 crate，目前**只做到最小開機**：在 QEMU `virt`（TCG）上以 Linux arm64 Image 進入、
EL2→EL1、解析 device tree、PL011 序列埠、例外向量、MMU（W^X、direct map）、frame allocator 與 heap（共用 `src/mm/heap.rs`）、
GICv2/GICv3、generic timer、PSCI 關機／重開機／啟動其他 CPU，然後跑自我測試並關機。
**沒有** user mode、system call、行程、檔案系統與其他驅動；未在實機上執行過。詳見 `docs/arm64.md`（含第二階段需要抽象化的清單）。

```sh
rustup target add aarch64-unknown-none-softfloat
make arm64-kernel     # 產生 build/arm64/Image
make test-arm64       # 14 個 QEMU 開機案例（GICv2/v3 × 1/4 CPU × 128 MiB/2 GiB 等）
make fuzz-arm64-fdt   # 在主機上對 device tree 解析器做 mutation fuzzing
```

`scripts/qemu-aarch64.sh` 先找 PATH 上的 `qemu-system-aarch64`，找不到則使用 `~/.local/qemu-root` 下免 root 解開的版本。

## 授權

| 範圍 | 授權 |
|---|---|
| 核心（`src/`、`user/`、`uefi/`）、工具（`tools/`、`scripts/`）、PomeloFS | GPL-2.0-only（見 `LICENSE`） |
| Windows 相容層（`nt-user/`） | MIT（見 `nt-user/LICENSE`） |
| 桌面環境（另一個倉庫 `pomelo-0.42-source`） | MIT |

每個原始檔開頭都有 `SPDX-License-Identifier` 與著作權標示（pake <pake@fedora.tw>，https://pomelo-os.org）。
不是 Pomelo 自己寫的內容（字型字形資料、Linux 的旗標名稱表等）和只在建置或測試時下載的第三方程式，列在
[THIRD-PARTY.md](THIRD-PARTY.md)，保留各自的授權。Windows 相容層依公開文件與實際程式的行為自行撰寫，
不含 Microsoft、Wine、ReactOS 或其他相容專案的程式碼。

## 路線圖

1. **Kernel 啟動** —— 開機、CPU 初始化、中斷、記憶體管理 ✅
2. **核心功能** —— Scheduler ✅、Process 與執行緒 ✅、IPC（pipe、訊號、futex、共享記憶體 ✅）、Filesystem（記憶體檔案系統與頁面快取 ✅；ext4 讀寫 ✅，日誌寫入待做）
3. **系統功能** —— System Call（約 110 個 ✅）、Shell（busybox ✅）、Driver（APIC、virtio-blk/net、中斷驅動的序列埠/鍵盤）、Network（TCP/IP、socket）
4. **桌面環境** —— 目標是在本核心上執行 Pomelo 桌面（`../pomelo-0.42-source`，C、wlroots compositor）。
   已完成前提：動態連結、執行緒、檔案 `mmap`、共享記憶體、Unix socket、`epoll` 系列、`/proc`、磁碟檔案系統、framebuffer 顯示與鍵盤。
   待做：DRM/KMS 介面、evdev 輸入（含滑鼠）、`/sys` 與 udev 所需介面、把 Ubuntu 圖形函式庫與編譯好的 Pomelo 裝進磁碟映像，然後啟動 `pomelo-compositor` 與第一個原生視窗。
   硬體方向（使用者已於 2026-11-21 確認）：標準介面自己寫（NVMe、AHCI、IOMMU、軟體 RAID、xHCI、HD Audio、UVC、ACPI），Wi-Fi／藍牙／顯卡加速以隔離行程執行 Linux 驅動。
   已完成：NVMe、AHCI、APIC/I/O APIC 中斷、Intel VT-d IOMMU（共用網域）。進行中：軟體 RAID（相容 Linux mdadm 陣列）
5. **AI 整合與最佳化** —— AI Agent、系統資源管理、效能測試、安全測試（fuzzing syscall 介面）

## 原始碼導覽

| 路徑 | 內容 |
|------|------|
| `src/arch/boot.rs` | PVH 進入點、32 位元轉 long mode |
| `src/arch/trap.rs` | IDT、例外/中斷/syscall 進入點、context switch、trap 分派 |
| `src/arch/{gdt,cpu,pic,serial,pvh}.rs` | GDT/TSS、CPU 功能與強化、計時器、序列埠、開機資訊 |
| `src/arch/acpi.rs` | ACPI 表格解析（MADT、DMAR、MCFG） |
| `src/arch/apic.rs` | 本機 APIC、I/O APIC、中斷向量配置、MSI 訊息位址 |
| `src/drivers/nvme.rs` | NVMe 驅動 |
| `src/drivers/ahci.rs` | AHCI（SATA）驅動 |
| `src/drivers/{igb,igc}.rs` | Intel 網卡：igb（82575 到 i211，QEMU `-device igb` 測試通過）與 igc（I225/I226）共用 advanced descriptor 環。**igc 未在真實硬體上測試**（開機訊息標 `untested hardware path`） |
| `src/drivers/gbe_selftest.rs` | `gbe.selftest`：igb/igc/RTL8125 的暫存器與環邏輯對照軟體模型的開機自我測試（沒有模擬器的晶片只能靠它與對照 Linux 原始碼審查） |
| `src/drivers/vmxnet3.rs` | VMware vmxnet3 網卡（QEMU 測試通過，未在 VMware 實測） |
| `src/drivers/r8169.rs` | Realtek RTL8125A/B 網卡（**未在真實硬體上測試**；RTL8168/8111 見下一列） |
| `src/drivers/{r8168,r8168_phy}.rs`、`src/drivers/firmware.rs` | Realtek RTL8168/8111/8411/8101/8102/8105/8106（PCIe 世代，輪詢；對照 Linux r8169 逐段移植，含各世代 EPHY/ERI/CSI 起始序列與 PHY 參數表，ASPM 關閉）。拒絕並記錄：PCI 的 RTL8169/8110、RTL8168dp、RTL8168ep/fp/8117（DASH）。PHY 韌體由 `firmware::request()` 從 `/lib/firmware/rtl_nic/*.fw`（需先 `zstd -d`）載入，缺少時照常運作。**未在真實硬體上測試**（開機訊息標 `untested hardware path`）；測試：`make test-nic3`（暫存器模型自我測試）。診斷：開機日誌的 `r8168:` 區塊、`/proc/net/nic_info`、`/sys/class/net/<if>/driver_info` |
| `src/drivers/sdhci.rs` | SD 主機控制器（SDHCI，PCI）與 SD 卡：ADMA2（或 PIO）、4 位元匯流排、高速模式，註冊為 `mmcblk0`（QEMU 測試通過） |
| `src/drivers/iommu.rs` | IOMMU 前端：依 DMAR／IVRS 選擇後端，`iommu=off` 等選項 |
| `src/drivers/vtd.rs` | Intel VT-d 後端 |
| `src/drivers/amdvi.rs`, `amdvi_ivrs.rs` | AMD-Vi 後端與 IVRS 解析（`/proc/iommu`、`amd_iommu=debug`，`make test-amdvi`） |
| `src/fs/{mount,backend}.rs` | 掛載表、磁碟檔案系統的後端介面 |
| `src/drivers/block.rs` | 區塊裝置共用介面（virtio-blk、之後的 NVMe/AHCI/RAID 都實作它） |
| `src/mm/phys.rs` | 實體頁框配置器（bitmap）與 COW 引用計數 |
| `src/mm/paging.rs` | 分頁表、核心位址空間 |
| `src/mm/vm.rs` | 使用者位址空間（匿名與檔案對映、需求分頁、copy-on-write、使用者記憶體存取） |
| `src/mm/{heap,kstack}.rs` | 核心 heap（位址排序 first-fit 串列，前面加 512 位元組以下的大小分級快取：配置與釋放 O(1)，快取中的區塊不合併、不計入 `used()`，小區塊的重複釋放偵測較弱）、帶 guard page 的行程核心堆疊 |
| `src/task/mod.rs` | 行程、執行緒、排程器、fork/clone/exit/wait、等待佇列 |
| `src/task/futex.rs` | futex |
| `src/task/signal.rs` | 訊號遞送與 sigreturn |
| `src/task/exec.rs` | execve、初始堆疊、ASLR |
| `src/fs/ramfs.rs` | 記憶體檔案系統、頁面快取、路徑解析、cpio 解包 |
| `src/fs/{mod,pipe,tty}.rs` | 開啟檔案與 fd 表、pipe、終端機 line discipline |
| `src/fs/{socket,epoll,eventfd,inotify}.rs` | Unix socket、epoll、eventfd/timerfd/signalfd、inotify |
| `src/fs/{procfs,ext2}.rs` | /proc、唯讀 ext2（開機根目錄用） |
| `src/fs/ext4/` | 可讀寫 ext2/3/4：`mount.rs`（超級區塊、功能旗標、orphan）、`cache.rs`（區塊快取、群組描述、點陣圖、配置）、`inode.rs`（inode、extent 樹）、`dir.rs`、`ops.rs`（`FsBackend` 實作）、`journal.rs`（jbd2 重放）、`crc.rs`、`selftest.rs` |
| `src/drivers/` | PCI、virtio 傳輸層、virtio-blk、顯示、PS/2 鍵盤 |
| `src/fbcon.rs` | 螢幕文字主控台 |
| `src/elf.rs` | ELF 載入器（直接對映頁面快取；含動態連結器） |
| `src/syscall/` | Linux syscall 層（`net.rs` socket、`event.rs` 就緒與事件） |
| `user/` | init（測試執行器）與 Linux 使用者測試程式（C） |
| `tools/` | initramfs 打包工具；ext4 測試（`ext4-test.py`、`ext4-hostile.py`、`ext4-journal-test.py`、`ext4-crash-test.py`、`ext4-all.sh`）、基準（`ext4-bench.py`）、取樣分析器（`qprof.py`） |
