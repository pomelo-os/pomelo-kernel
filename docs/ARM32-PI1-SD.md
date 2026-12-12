# Pomelo arm32 階段 0:樹莓派 1 / Zero 的 SD 卡包

這是一個**開機測試**,不是完整的作業系統。它只會在序列埠印出檢查結果,沒有行程、使用者模式、檔案系統。
**從沒在實體板子上跑過**,只在 QEMU(`raspi1ap`)測過。細節和限制見 `docs/ARM32.md`。

適用:Raspberry Pi 1 A/B/A+/B+、Zero、Zero W(BCM2835)。Pi 2 以後請不要用這包。

## 你需要
* 一張 SD 卡(內容會被清掉),讀卡機。
* **3.3 V 的 USB 序列線**(CP2102、FT232、CH340 等,必須是 3.3 V,不能接 5 V)。**沒有序列線就看不到任何輸出**:這個版本不會亮燈、不會出 HDMI 畫面。

## 包裡有什麼
| 檔案 | 用途 |
|---|---|
| `pomelo-arm32-pi1.img` | 整張 SD 卡映像(128 MiB,MBR + FAT32),用方法 B 寫入 |
| `sdcard-files/` | 同樣的檔案,用方法 A 複製到卡上 |
| `SHA256SUMS` | 校驗碼:`shasum -a 256 -c SHA256SUMS` |

`sdcard-files/` 內:`kernel.img`(Pomelo)、`config.txt`、`bootcode.bin`、`start.elf`、`fixup.dat`、`LICENCE.broadcom`。
後四個是 Broadcom 的韌體(raspberrypi/firmware 標籤 1.20260915,SHA-256 已核對),授權見 `LICENCE.broadcom`,不是 GPL。

## 方法 A:複製檔案(最簡單,不用指令)
1. 打開「磁碟工具程式」,選到 **SD 卡本身**(不是下面的分割區;選單 檢視 → 顯示所有裝置)。
2. 按「清除」:格式選 **MS-DOS (FAT)**,方案選 **主開機記錄 (Master Boot Record)**。
3. 把 `sdcard-files/` **裡面的**檔案全部複製到卡的根目錄(不是整個資料夾)。
4. 退出 SD 卡。

## 方法 B:寫入映像(`dd`)
**選錯磁碟會毀掉你的資料。** 先看清楚容量。
```
diskutil list                                   # 找到 SD 卡,例如 /dev/disk4(看容量、看 external, physical)
diskutil unmountDisk /dev/disk4
sudo dd if=pomelo-arm32-pi1.img of=/dev/rdisk4 bs=4m
diskutil eject /dev/disk4
```
(`rdisk4` 的 r 是 raw 裝置,比較快;`bs=4m` 是 macOS 的寫法。)也可以用 Raspberry Pi Imager 的「Use custom」選這個 `.img`。

## 接線與看輸出
Pi 1 的 40/26 針排針(編號從有方塊焊點、靠 SD 卡那端的角開始):

| 序列線 | Pi 排針 |
|---|---|
| GND | 6 |
| RX(序列線收) | 8(GPIO14,Pi 的 TX) |
| TX(序列線送) | 10(GPIO15,Pi 的 RX) |

不要接 5 V。電腦端:`screen /dev/tty.usbserial-XXXX 115200`(`ls /dev/tty.usb*` 找名稱),8N1。結束 `screen`:Ctrl-A 然後 K。

## 預期看到什麼
先出現韌體的開機訊息(`uart_2ndstage=1`),然後是:
```
Pomelo OS arm32 phase 0 (ARMv6, Raspberry Pi 1 class)
boot: r0=... uart clock request answered
cpu: MIDR 0x410fb767 ...
ok   CPU is an ARM1176 ...
...
ARM32 BOOT OK
```
之後板子會**自己重啟並再印一輪**(這是設計:用看門狗重啟當作結束),所以輸出會一直循環。

## 結果怎麼判讀(請把看到的貼回來)
* 韌體訊息有、Pomelo 的字沒有:韌體找到卡但沒跑起我們的程式,或序列埠設定不對。把韌體訊息貼回來。
* Pomelo 的字是亂碼:鮑率不對(UART 時脈沒有照預期)。貼回來,可以改。
* 有字但有 `FAIL` 行:貼那一行,就是真機和模擬器的差異。
* 什麼都沒有:先檢查接線 TX/RX 有沒有接反、序列線是不是 3.3 V、SD 卡是否 MBR + FAT。
* 看到 `ARM32 BOOT OK`:Pi 1 的第一次真機開機成功。

## 重新產生這個包
```
./build-arm32.sh
./make-pi1-package.sh FWDIR      # FWDIR:放 bootcode.bin start.elf fixup.dat LICENCE.broadcom 的目錄
```
