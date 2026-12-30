Put these files in inputs/:

BL_S918BXXS6CXGA_*.tar.md5
Official CXGA BL package. Contains uefi.elf.lz4.

BL_S918BXXS8DYI3_*.tar.md5
Official DYI3 BL package. Contains abl.elf.lz4.

uefivarstore.img
Stock F5 dump, 512 KiB.
Reference SHA-256: b3c434fb5470fe13811317eca3b961d3f30d04b12cf57f8d50964a85e7cf96df
Other stock F5 CSCs may differ; build.py warns and asks to confirm. If DefaultBDSBootApp is missing, build.py warns, asks to confirm, and inserts DefaultBDSBootApp=LinuxLoader.

Dump it with root:

  adb exec-out "su -c 'dd if=/dev/block/by-name/uefivarstore bs=4096 count=128 2>/dev/null'" > inputs/uefivarstore.img
  shasum -a 256 inputs/uefivarstore.img

Do not commit these files.
