# Pomelo arm32 階段 0:樹莓派 1 / Zero 的 SD 卡包

> 注意:這包只適用 Pi 1 / Zero(BCM2835)。Pi 3 請用 `docs/ARM64-PI3-SD.md`。

這是一個**開機測試**,不是完整的作業系統。它只會在螢幕(HDMI)和序列埠印出檢查結果,沒有行程、使用者模式、檔案系統。
**從沒在實體板子上跑過**,只在 QEMU(`raspi1ap`)測過。細節和限制見 `docs/ARM32.md`。
結果會同時印在 **HDMI 螢幕**和序列埠上,所以只接螢幕就看得到。

適用:Raspberry Pi 1 A/B/A+/B+、Zero、Zero W(BCM2835)。Pi 2 以後請不要用這包。

## 你需要
* 一張 SD 卡(內容會被清掉),讀卡機。
* 一台接 HDMI 的螢幕(或電視)。
* 選配:**3.3 V 的 USB 序列線**(CP2102、FT232、CH340 等,必須是 3.3 V,不能接 5 V),可以看韌體的開機訊息。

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

## 開機後你會看到什麼(HDMI)
1. 通電後先出現**彩虹方塊**(韌體畫的)。**這證明 SD 卡和韌體都正常。** 如果連彩虹方塊都沒有,問題在卡、檔案、電源或螢幕,還沒到 Pomelo。
2. 之後螢幕切成黑底白字,印出:
```
Pomelo OS arm32 phase 0 (ARMv6, Raspberry Pi 1 class)
screen: frame buffer 640x480 ...
cpu: MIDR 0x410fb767 ...
ok   CPU is an ARM1176 ...
...
11 checks, 0 failed
ARM32 BOOT OK
halted: the board stays here; switch it off to stop
```
3. 然後**停在那裡**(板子不會重啟),拔電源就結束。

## 綠色 ACT 燈的閃爍代碼(螢幕沒字、也沒序列線時用這個)
韌體讀 SD 卡時綠燈會亂閃;之後 Pomelo 開始跑,燈會依序打出代碼(每組之間停約 1 秒):

| 燈號 | 意思 |
|---|---|
| 1 下 | Pomelo 核心已經在跑 |
| 接著 2 下 | 韌體有回應信箱(正常) |
| 接著 6 下 | 韌體沒回應信箱 |
| 接著 3 下 | 取得 HDMI framebuffer,文字應該出現在螢幕 |
| 接著 5 下 | 沒拿到 framebuffer(螢幕不會有字) |
| 最後慢閃(約每秒 1 次) | 所有檢查通過(`ARM32 BOOT OK`) |
| 最後快閃(每秒約 5 次) | 有檢查失敗,或發生致命例外 |
| 完全沒有以上代碼 | 核心沒跑起來(或你的板子的燈不在 GPIO16/47) |

## 結果怎麼判讀(請拍照,並告訴我燈怎麼閃)
* 有彩虹方塊,之後黑畫面或沒有文字:韌體跑了。看燈號代碼就知道停在哪一步。
* 有文字、全是 `ok`、最後 `ARM32 BOOT OK`:Pi 1 的第一次真機開機成功。
* 有 `FAIL` 行:拍下那一行,就是真機和模擬器的差異。
* 螢幕出現「FATAL exception」:拍下位址。
* 沒有彩虹方塊:換電源、重做卡、確認是 MBR + FAT、確認檔案在根目錄。
* **螢幕右上角的黃色閃電 = 欠壓警告**(電源低於約 4.63 V)。先換一個 5 V、1 A 以上、線短的電源,不要用電腦的 USB 孔。欠壓會讓板子不穩定,結果不可信。

## 序列線(選配)
可以看到韌體本身的開機訊息(`uart_2ndstage=1`),也能把輸出存成文字。Pi 1 排針(編號從靠 SD 卡那端、有方形焊墊的角開始):

| 序列線 | Pi 排針 |
|---|---|
| GND | 6 |
| RX(序列線收) | 8(GPIO14,Pi 的 TX) |
| TX(序列線送) | 10(GPIO15,Pi 的 RX) |

不要接 5 V。電腦端:`screen /dev/tty.usbserial-XXXX 115200`,8N1;結束 `screen`:Ctrl-A 然後 K。如果序列埠的字是亂碼,是鮑率問題,請告訴我。

## 重新產生這個包
```
./build-arm32.sh
./make-pi1-package.sh FWDIR      # FWDIR:放 bootcode.bin start.elf fixup.dat LICENCE.broadcom 的目錄
```
