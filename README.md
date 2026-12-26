# momix_ac706N_boot
Tool untuk masuk ke bootloader joyo momix cab versi chipset AC706N dengan menggunakan USB-C 

Step by step target MOMIX-CAB USB Boot Tool:
  1. Detect MOMIX-CAB
  2. Read USB descriptors
  3. Identify USB interfaces
  4. Enter bootloader
  5. Detect Jieli UBOOT
  6. Identify chipset
  7. Backup firmware
  8. Selesai

Spesifikasi AC7066A JieLi AC7066A
AC706N Series — BR29- DSP 32-bit, 192 MHz
- Floating Point Unit (FPU)
- Internal Flash
- USB Full Speed
- ADC, DAC dan I²S
- Kemasan QFN32

Repository dan SDK yang digunakan sebagai referensi
  |Sumber Repositori|Keterangan|
  |:---|:---|
  [Jieli fw-Bootloader](https://gitee.com/Jieli-Tech/fw-AC79_AIoT_SDK)	| Bootloader resmi |
  |[AC706 LE Audio SDK 2.0.0](https://gitlab.zh-jieli.com/JL-Studio/Leaudio/706N/AC706_le_audio_2.0.0)	| SDK AC706N / BR29 |
  |[jl-uboot-tool](https://github.com/kagaimiq/jl-uboot-tool?utm_source=chatgpt.com)	| Komunikasi UBOOT dan firmware backup |
  

Ekseskusi program backup firmware di Terminal WIndows CMD
  ```Power Shell
  python .\momix_br29_flash_backup_v06.py backup --device "\\.\HardDiskVolume6" --out-dir .\backup_momix_01
  ```
