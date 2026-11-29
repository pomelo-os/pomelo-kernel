# Pomelo OS 原始碼包（版本 20261128）

Pomelo OS 是以 Rust 撰寫、相容 Linux 系統呼叫 ABI 的 x86_64 作業系統核心，以及建置在它上面的系統程式、Windows 相容層與測試。

- **網站：** <https://www.pomelo-os.org>
- **聯絡：** <pake@fedora.tw>
- **版權：** Pomelo OS 團隊。各檔案開頭的 SPDX 標頭與版權行說明該檔的授權。

> 20261128 版相對 20261124 版新增:AI 冷啟動背景預讀、AI 服務安全加固(`aisvc`、chroot/seccomp/rlimit)、PomeloFS 大檔案效能與資料安全、IPv6、Wi-Fi 與藍牙真晶片橋接、HDA/AC97/SB16 音效補完、nice 排程。第三方下載檔(`tools/mingw`、`tools/nsis`、`tools/msitools`、`*.msi`、`*.zip`、`*.tar.gz`)與建置產物未包含。`pomelo/nt-user/` 是另一個工作階段進行中的狀態,`LICENSE-MIT` 沿用 20261124 版的檔案(目前的工作目錄裡找不到它)。
>
> 這份快照取自一個工作目錄，不是版本控制系統的正式發行版。
> 它是在 QEMU/KVM 上驗證過的狀態；**沒有任何一項在真實硬體上驗證過**（VirtualBox 只開機到登入與桌面）。

## 授權

| 範圍 | 授權 | 說明 |
|---|---|---|
| 核心與所有驅動（`pomelo/src/`）、aarch64 移植（`pomelo/arm64/`）、開機程式（`pomelo/boot/`、`pomelo/uefi/`）、`pomelofs`、`ntfs-ro`、`btrfs-ro`、`lvm2`、`partparse`、`tpm2` | **GPL-2.0-only** | 見各 crate 的 `LICENSE` |
| `pomelo/user/wifihost/`、`pomelo/user/drvhost/` | **GPL-2.0-only** | 執行 Linux 的 cfg80211/mac80211（GPL-2.0） |
| 其他 `pomelo/user/`（系統程式與測試） | GPL-2.0-only | 與核心同一個授權 |
| Windows 相容層 `pomelo/nt-user/` | **MIT** | 見 `pomelo/nt-user/LICENSE-MIT` |
| `pomelo/tools/`、`pomelo/docs/` | **尚未授權** | 目前不發佈；未授權前請勿散布 |

從 Linux 或其他專案移植的檔案，保留原作者的版權與授權聲明，沒有改寫成本團隊的標頭（例如 `pomelo/src/drivers/r8168.rs`、部分 `pomelo/user/drvhost/`、`pomelo/user/wifihost/`）。

## 目錄

| 目錄 | 內容 |
|---|---|
| `pomelo/` | 核心（`src/`）、UEFI 與 BIOS 開機、使用者程式與測試（`user/`）、建置與測試腳本（`tools/`、`scripts/`）、文件（`docs/`）、`Makefile`、Windows 相容層（`nt-user/`） |
| `pomelofs/` | PomeloFS 檔案系統引擎（寫時複製 B-tree、快照、加密、完整性）與主機工具 |
| `ntfs-ro/`、`btrfs-ro/` | NTFS、Btrfs 唯讀引擎 |
| `lvm2/` | LVM2 唯讀組裝（線性、條帶） |
| `partparse/` | MBR/GPT 分割表解析 |
| `tpm2/` | TPM 2.0 用戶端與測試 |

各 crate 以相對路徑相依（`../pomelofs` 等），所以**請保持這個目錄並排的結構**。

## 路徑設定（重要）

本包沒有開發機的絕對路徑。`Makefile` 以 `pomelo/` 的上一層目錄（`KROOT`）尋找旁邊的資料夾；**`make kernel` 與 `make test` 不需要下表任何一項**，只需要網路（第一次會抓 Rust 的 `smoltcp` 與 Linux 7.3.5 壓縮檔）。其餘目標需要的位置：

| 設定 | 用途 | 預設（本包內） |
|---|---|---|
| `make DEBS=…` | 預編套件目錄（只有安裝映像與桌面映像需要） | 包的上一層的 `pomelo-os-debs` |
| `make DESKTOP_DEBS=…` | 桌面套件目錄 | 包的上一層的 `pomelo-os-debs-desktop` |
| `make LINUX_TARBALL=…` / `LINUX_SRC=…` | Linux 7.3.5 原始碼（驅動宿主與 Wi-Fi 需要） | 旁邊有 `reference/linux-7.3.5` 或 `upstream-cache/linux-7.3.5.tar.xz` 就用它；都沒有時 **`make` 會自動從 kernel.org 下載**（約 162 MB）到 `build/dl/`，比對 SHA-256 後解出需要的部分 |
| `make FONTSRC=…` | 桌面字型 | 包的上一層的 `pomelo-desktop-build/…` |
| 環境變數 `MTOOLS_BIN` | `mtools` 所在目錄（測試用） | `fattools/root/usr/bin`（不在本包內） |
| 環境變數 `COMPAT_RELEASE` | 相容性分數的參考檔（`tools/compat-score.py`） | `release/compat-score.json`（不在本包內） |

`tools/` 內有些 Python 測試也寫死了 `~/.fonts/…` 之類的字型路徑；字型不存在時對應測試會略過或失敗。

## 建置

需求：Rust（stable，含 `x86_64-unknown-none` target）、gcc 與靜態 glibc、Python 3、QEMU（`scripts/qemu.sh` 會找 PATH 或 `~/.local/qemu-root`）。
UEFI 載入程式用 `RUSTC_BOOTSTRAP=1 cargo build -Zbuild-std`（需要 rust-src 與第一次的網路）。

```sh
cd pomelo
make kernel              # 建置核心
make test                # 建置全部並在 QEMU 開機跑完整測試套件（成功顯示 TEST PASSED）
make arm64-kernel        # aarch64 最小開機核心（需要 rustup target add aarch64-unknown-none-softfloat）
make test-arm64          # 在 qemu-system-aarch64 的 virt 機型跑 aarch64 自我測試
make install-image       # 產生可開機的 GPT 磁碟映像 build/pomelo-install.img（需要 pomelo-os-debs）
make install-image-bios  # 同一映像並可在傳統 BIOS 開機（docs/bios-boot.md）
make desktop-image       # 產生含圖形桌面的映像 build/pomelo-desktop.img
```

用 KVM 加速：`sg kvm -c 'POMELO_ACCEL=kvm make test'`（需要 `kvm` 群組）。
測試目標很多，例如 `test-disk test-usb test-usb2 test-uefi test-gpu test-wayland test-sysfs test-nic test-install test-install-bios test-pcie test-cpuinfo test-amdvi test-i2cgpio test-tpm2 test-secureboot`，以及 `tools/{pfs,lvm,fat,net}-test.py`、`tools/smpx-test.py`。
注意 `test-install`、`test-install-bios` 與 `desktop-image` 會把核心換成開機模式，之後請先 `make test` 再跑其他 Python 測試。

**`make gpiod-fetch`**：`test-i2cgpio` 需要 libgpiod 的原版工具，這個目標只下載 deb 並解到 `build/gpiod`，不會安裝到系統。

**解開 passlist 原始碼（建置 pl_* 測試程式時需要）：**

```sh
cd pomelo/tools/passlist && mkdir -p work
for a in src/*.tar.gz; do tar xzf "$a" -C work; done
unzip -q src/sqlite.zip -d work
./build.sh && ./build32.sh     # 產生 build/*.exe（需要 tools/mingw，見 tools/mingw/env.sh）
```

`tools/mingw/env.sh` 會把私有的 MinGW 工具鏈加進 PATH；工具鏈本身（`tools/mingw/root`、`debs`）不在本包內。

## 這份包「不包含」的東西

| 項目 | 原因 | 如何取得 |
|---|---|---|
| `target/`、`build/`、`uefi/target/` 與各 crate 的 `target/`、`target-*/` | 建置產物 | `make` 重新產生 |
| `pomelo-os-debs`、`pomelo-os-debs-desktop` | 預先編好的 `.deb` 套件 | 安裝映像需要；桌面套件由 `tools/desktop/build-desktop-debs.py` 組出 |
| `pomelo-0.42-source` | 桌面原始碼（C），另外打包 | `export/pomelo-desktop-source-0.42.tar.gz` |
| `tools/mingw/root`、`tools/mingw/debs*`、`tools/python-embed`、`tools/passlist/work`、`tools/nsis/root`、`tools/apps/run`、`tools/msi/*.msi` | 下載的第三方工具、安裝檔與程式 | `tools/*/fetch.sh`、`docs/NT-BRANCH.md`、`docs/APPS.md` |
| Linux 7.3.5 原始碼 | 參考用，約 1.8 GB | 驅動宿主與 Wi-Fi 的建置會自己解壓需要的部分 |
| 私鑰與 Secure Boot 金鑰 | 不進原始碼與映像 | `make sb-keys` 產生到你自己的目錄（`SB_KEYDIR`） |

## 目前驗證到的功能（QEMU/KVM）

- **核心：** Linux ABI（196 個系統呼叫編號有處理）、動態連結、執行緒、signal、socket、epoll、pty、可搶佔排程、**SMP**（x2APIC，最多 256 CPU 的定義；實際測試到 4/8 顆）、W^X/SMEP/SMAP 等防護、XSAVE/AVX 狀態保存（`/proc/cpuinfo` 旗標跟隨實際啟用狀態）。
- **開機：** UEFI（自有載入程式）、**傳統 BIOS**（MBR + 第二階段，同一映像雙開機）、**Secure Boot**（自有金鑰簽章的載入程式與核心驗證；另有 shim 15.8 鏈與 MokManager 註冊流程）。
- **檔案系統：** PomeloFS（自有）、ext2/3/4 讀寫、FAT12/16/32、exFAT 讀寫、NTFS 與 Btrfs 唯讀、XFS 僅辨識；MBR/GPT；LVM；軟體 RAID。
- **網路：** smoltcp IPv4（TCP/UDP/ICMP/DHCP）；網卡 virtio-net、e1000/e1000e、igb、igc、vmxnet3、RTL8139、RTL8168/8111 家族、RTL8125、USB 網卡（RNDIS/CDC）。
- **USB：** xHCI、集線器、HID、隨身碟、FTDI/CDC-ACM 序列埠、UVC webcam、藍牙 HCI、USB 音效播放。
- **顯示與輸入：** UEFI GOP、DRM/KMS（virtio-gpu、vmware-svga、bochs、通用 framebuffer）、軟體 3D、Wayland、PS/2/USB/virtio 輸入（evdev）。
- **平台：** ACPI（AML 直譯器、S5 關機、電源鍵、電池、溫度、風扇、I²C 裝置自動列舉）、**PCI Express**（ECAM、MSI/MSI-X、熱插拔（輪詢）、AER 唯讀記錄）、**IOMMU**（Intel VT-d 與 AMD-Vi；AMD-Vi 只在 QEMU `amd-iommu` 驗證）、`/sys` 與 uevent/netlink、音效（HDA）、RTC、**I²C/SMBus**（Intel i801、AMD piix4 暫存器模型；SPD 寫入預設拒絕）、**GPIO**（libgpiod 字元裝置、ACPI 事件）、**SPI**（spidev、DesignWare SSI 軟體模型；刻意不做 SPI flash 存取）、**TPM 2.0**（TIS 與 CRB、ACPI TPM2 表、`/dev/tpm0`、PomeloFS 防回滾與金鑰封存）、**CPU 資訊與 NUMA**（CPUID 解碼、拓撲與快取、SRAT/SLIT、`get/set_mempolicy`、`mbind`；沒有節點感知配置）。
- **aarch64（ARM）第一階段：** 獨立的 `arm64/` crate，在 QEMU `virt` 機型（只有軟體模擬）開機並自我測試：EL2→EL1、PL011 與裝置樹解析、例外向量、MMU 與 W^X、記憶體配置、GIC v2/v3、計時器中斷、PSCI 關機/重開機、以 PSCI 啟動其他 CPU。**沒有使用者模式、系統呼叫、行程、檔案系統與其他驅動，還不能執行程式；沒有任何真實 ARM 硬體驗證。** 見 `docs/arm64.md`。
- **驅動宿主：** 在隔離的使用者行程（IOMMU 保護）執行**未修改**的 Linux 驅動：e1000、以及 cfg80211/mac80211（Wi-Fi 堆疊）。

## 最近一次驗證（2026-11-24，KVM）

- `make test`（SMP=4）：209 項通過、0 失敗、24 項略過。略過的是 dotnet 與部分應用程式測試，它們需要的輸入檔不在這份包裡。
- `test-secureboot` 12/12；`test-tpm2`、`test-install`、`test-install-bios`、`test-pcie`、`test-cpuinfo`、`test-amdvi`、`test-i2cgpio` 通過。
- `test-uefi` 的完整測試案例需要 512 MiB 記憶體（預設已改為 512M）。
- **乾淨目錄驗證（2026-11-26）：** 把包解到一個全新目錄、不提供任何旁邊的資料夾，`make kernel` 成功，`make test`（KVM）105 項通過、0 失敗。項目比主樹少，是因為沒有 MinGW 工具鏈時 Windows 測試程式（`ct_*`、`pl_*` 等）不會被建置，對應測試不編入。
- 主樹（有全部工具鏈）：`make test SMP=4` 215 項通過、0 失敗、28 項略過；`make test-arm64` 14 項通過。

## 已知沒做、或沒有真機驗證

- **沒有真機驗證：** 所有硬體驅動（含 AMD-Vi、SPI、GPIO、piix4、TPM CRB、Secure Boot、BIOS 開機）、igc、RTL8125、RTL8168、UVC webcam、藍牙、I²C 觸控板、ACPI 電池/溫度/風扇（只用合成表）。真實韌體的 TPM（fTPM/PTT）與 Secure Boot 金鑰註冊選單也沒試過。
- **沒做：** 電源管理（S3/S4、C/P-state）、混合核心排程、虛擬化（VMX/SVM/KVM）、CPU 熱插拔、Intel/AMD/NVIDIA 顯卡驅動、真實 Wi-Fi 晶片驅動、Bluetooth L2CAP/RFCOMM、Xwayland、IPv6、NUMA 感知配置、MSI-X 給驅動宿主、PomeloFS 當根與加密解鎖、安裝程式在 Pomelo 內執行。
- **效能：** PomeloFS 在小檔建立、改名、`copy_file_range`、`stat`、刪除領先 Linux 的 ext4/xfs/btrfs；大檔循序寫入、冷讀、`small_sync` 仍落後 xfs/btrfs。「全面優於 btrfs/xfs」沒有數據支持。
- 測試帳號：映像裡 `root`/`pomelo`、`pomelo`/`pomelo`，**僅供測試，請勿接上外部網路**。

詳細的設計與各子工作的交付說明在 `pomelo/docs/`（例如 `cpu.md`、`iommu.md`、`secure-boot.md`、`i2c-gpio.md`、`bios-boot.md`、`pci.md`）。
