# Pomelo arm64:樹莓派 3(B / B+ / Zero 2 W)的 SD 卡包

這是 Pomelo 的 arm64 核心,加上 **HDMI 文字主控台**:開機日誌(記憶體、CPU、8 項自我測試)會畫在螢幕上。
**從沒在實體板子上跑過**,只在 QEMU(`raspi3b`)測過。沒有 USB 鍵盤驅動,所以螢幕上只能看開機日誌,不能打字。

適用:Raspberry Pi 3 Model B / B+、Zero 2 W(BCM2837)。Pi 1 / Zero 請用 arm32 那包(`docs/ARM32-PI1-SD.md`)。

## 你需要
* SD 卡(內容會被清掉)、讀卡機、HDMI 螢幕。
* 電源:5 V、至少 1 A(建議 2.5 A),**線要短而粗**。螢幕右上角出現黃色閃電 = 欠壓,結果不可信,先換電源和線。
* 選配:3.3 V 的 USB 序列線(GPIO14/15,115200 8N1)。

## 包裡有什麼
| 檔案 | 用途 |
|---|---|
| `pomelo-arm64-pi3.img` | 整張 SD 卡映像(MBR + FAT32),用方法 B 寫入 |
| `sdcard-files/` | 同樣的檔案,用方法 A 複製到卡上 |
| `SHA256SUMS` | 校驗碼:`shasum -a 256 -c SHA256SUMS` |

`sdcard-files/`:`kernel8.img`、`initramfs.cpio`、`config.txt`、`cmdline.txt`、三個 Pi 3 的 `.dtb`,以及 Broadcom 韌體 `bootcode.bin`、`start.elf`、`fixup.dat`、`LICENCE.broadcom`(raspberrypi/firmware 1.20260915,SHA-256 已核對;授權見 LICENCE.broadcom)。

## 方法 A:複製檔案(最簡單)
1. 磁碟工具程式 → 檢視 → 顯示所有裝置,選到 **SD 卡本身**。
2. 「清除」:格式 **MS-DOS (FAT)**,方案 **主開機記錄 (Master Boot Record)**。
3. 把 `sdcard-files/` **裡面的**全部檔案複製到卡的根目錄。
4. 退出,插進 Pi 3,接 HDMI,通電。

## 方法 B:寫入映像
```
diskutil list                      # 看清楚容量與 external
diskutil unmountDisk /dev/diskN
sudo dd if=pomelo-arm64-pi3.img of=/dev/rdiskN bs=4m
diskutil eject /dev/diskN
```

## 開機後你會看到什麼
1. 先是**彩虹方塊**(韌體畫的,證明卡與韌體正常)。
2. 之後螢幕變成黑底白字(1024x768),印核心日誌:`mem:`、`cpu:`、`vcfb: 1024x768 frame buffer …`、`arm64: selftest 1/8 … 8/8 summary: ok`。
3. 日誌滿了會往下環狀覆蓋(最舊的行被蓋掉),不會捲動。

## 請拍照回報
* 有彩虹但之後沒文字:韌體跑了,核心沒到畫面;告訴我(最好接序列線看 `uart_2ndstage` 的訊息)。
* 有文字:拍下整個畫面,特別是 `selftest` 那幾行是 `ok` 還是 `FAIL`。
* 欠壓閃電:先處理電源。

## 重新產生這個包
```
./build-arm64.sh --package
./make-pi3-package.sh FWDIR INITRAMFS     # FWDIR:Broadcom 韌體目錄;INITRAMFS:凍結的 initramfs.cpio
```
