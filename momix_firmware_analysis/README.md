# MOMIX-CAB offline analysis

  Input SHA256 verified against backup manifest.  
  JLFS header and top directory use fixed ENC;  
  app area uses address-dependent SFC-style decoding. Unique candidate validated by expected name, header CRC, multiple directory CRCs, and decoded data CRC.  
  No hardware communication; original file not modified.  
  Application entry 0x07E00100 (matches isd_config_rule.c), physical flash app payload 0x000F00–0x04F607.  
  SDK download.c concatenates text/data and other sections, so extracted app.bin is not an ELF / source project.  
  Decoded cfg_tool.bin metadata includes AC706N-demo, 2.0.0, patch_08, br29_3In1_soundbox.  
  stream.bin contains ADC/DAC/mixer/EQ/DRC/NoiseGate and USB-related labels. Active routing and parameters not established.  
  
  ## Memory layout: 
  |Address | Keterangan|
  |:---|:---|
  |0x000000–0x00009F| header/directory; |
  |0x0000A0–0x000D90| SPL; |
  |0x000D91–0x000DF8| config; |
  |0x000E00–0x04F607| app area; |
  |0x04F608–0x050447| tone_zh directory (not exported); |
  |0x050448–0x0506F1| cfg resource; |
  |0x0506F2–0x052A3B| stream resource;| 
  |0x052A3C–0x052AFF| padding; |
  
  VM 0x052B00–0x07EEFF; 
  BTIF 0x07EF00–0x07FEFF; 
  key_mac 0x07FF00–0x07FFFF (reserved, no export). 
  PRCT overlaps whole protected area 0x000000–0x052AFF. 
  Not valid to equate erased bytes with free firmware allocation.
  
  References:
  - https://kagaimiq.github.io/jielie/datafmt/jlfs.html
  - https://kagaimiq.github.io/jielie/datafmt/newfw.html
  - https://github.com/kagaimiq/jl-misctools/blob/main/firmware/fwunpack_newfw.py
  - user-supplied jl-uboot-tool.zip jltech/cipher.py, download.c, isd_config_rule.c
  - Do not flash any files here. Raw physical flash/restorability not proven.
