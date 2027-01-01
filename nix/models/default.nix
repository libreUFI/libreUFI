{
  openwrtTargets = {
    "u6-plus" = {
      url = "https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/openwrt-25.12.7-mediatek-filogic-ubnt_unifi-6-plus-squashfs-sysupgrade.bin";
      sha256 = "ebbf36a9b69e869406eaf4e92c68a188d2de3befe64d61089cddbdd10ba74822";
      maxSlotBytes = 32374784; # 30.88 MiB
      releaseTag = "25.12.7";
    };
    "u6-lr-v2" = {
      url = "https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/mt7622/openwrt-25.12.7-mediatek-mt7622-ubnt_unifi-6-lr-v2-squashfs-sysupgrade.bin";
      sha256 = "2df588936d1baa8d73badc27f37f56341b4a006d8b95f47912e568ec783f7fe6";
      maxSlotBytes = 32374784; # 30.88 MiB
      releaseTag = "25.12.7";
    };
    "u6-pro" = {
      url = "https://downloads.openwrt.org/snapshots/targets/qualcommax/ipq50xx/openwrt-qualcommax-ipq50xx-ubnt_unifi-6-pro-squashfs-sysupgrade.bin";
      sha256 = "b1257cd9bdf8298334d918334beb7e83ee2afe8a3635482447524f7c6b0688d8";
      maxSlotBytes = 67108864; # 64.00 MiB (0:HLOS_1 kernel slot; SquashFS root goes to 2 GiB log partition)
      releaseTag = "snapshot-r39956";
    };
    "uap-ac-mesh-pro" = {
      url = "https://downloads.openwrt.org/releases/25.12.7/targets/ath79/generic/openwrt-25.12.7-ath79-generic-ubnt_unifiac-mesh-pro-squashfs-sysupgrade.bin";
      sha256 = "445575f2ee4cb41fc2e1d8dccb92f0bde3c347d9ef811447d7017baea354ee8e";
      maxSlotBytes = 15204352; # 14.50 MiB (leaves >= 640 KiB JFFS2 rootfs_data in 15.125 MiB firmware partition)
      arch = "mips";
      releaseTag = "25.12.7";
    };
  };

  u7Targets = {
    "u7-pro-xg" = {
      systemId = "a6a9";
      fdtNode = "fdt-a6a9";
      configNode = "config-a6a9";
      dtsFile = ../../hw/dts/ipq5332-u7-pro-xg-a6a9.dts;
      maxSlotBytes = 134217728; # 128 MiB
    };
    "u7-pro-xgs" = {
      systemId = "a6ae";
      fdtNode = "fdt-a6ae";
      configNode = "config-a6ae";
      dtsFile = ../../hw/dts/ipq5332-u7-pro-xg-a6a9.dts;
      maxSlotBytes = 134217728; # 128 MiB
    };
  };
}
