# Custom Linux 6.12+ Kernel Configuration Specification

DevForge OS compiles a mainline **Linux 6.12+ LTS/Stable** kernel from source. Rather than blindly copying a 5,000-module generic distro config, we start from a clean `x86_64` base (`make x86_64_defconfig`) and layer our explicit fragment (`devforge.config`).

---

## 1. Mandatory Core & `sched_ext` Flags

These flags are strictly required for our custom eBPF scheduler (`scx_devforge`) and BPF CO-RE (Compile Once – Run Everywhere) support:

```kconfig
# sched_ext & eBPF Infrastructure
CONFIG_SCHED_CLASS_EXT=y
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_BPF_JIT_DEFAULT_ON=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT=y
CONFIG_PAHOLE_HAS_SPLIT_BTF=y
CONFIG_BPF_LSM=y
CONFIG_FTRACE=y
CONFIG_FUNCTION_TRACER=y
```

---

## 2. Low-Latency Preemption & Timer Tuning

```kconfig
# Desktop / Interactive Responsiveness
CONFIG_PREEMPT=y
CONFIG_PREEMPT_DYNAMIC=y
CONFIG_HZ_1000=y
CONFIG_HZ=1000
CONFIG_NO_HZ_IDLE=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_CPU_FREQ=y
CONFIG_CPU_FREQ_DEFAULT_GOV_SCHEDUTIL=y
CONFIG_X86_INTEL_PSTATE=y
CONFIG_X86_AMD_PSTATE=y
```

---

## 3. Memory Management, `zram` & `cgroups v2`

```kconfig
# Compressed RAM Swap & Ephemeral Caches
CONFIG_ZRAM=y
CONFIG_ZRAM_BACKEND_ZSTD=y
CONFIG_ZRAM_DEF_COMP_ZSTD=y
CONFIG_CRYPTO_ZSTD=y
CONFIG_ZSTD_COMPRESS=y
CONFIG_ZSTD_DECOMPRESS=y
CONFIG_TMPFS=y
CONFIG_TMPFS_POSIX_ACL=y
CONFIG_TMPFS_XATTR=y
CONFIG_OVERLAY_FS=y
CONFIG_SQUASHFS=y
CONFIG_SQUASHFS_ZSTD=y

# cgroups v2 Full Controller Support
CONFIG_CGROUPS=y
CONFIG_MEMCG=y
CONFIG_BLK_CGROUP=y
CONFIG_CGROUP_SCHED=y
CONFIG_CGROUP_PIDS=y
CONFIG_CGROUP_FREEZER=y
CONFIG_CGROUP_CPUACCT=y
CONFIG_CPUSETS=y
CONFIG_PSI=y
```

---

## 4. Graphics, Storage & Laptop Hardware Compatibility

```kconfig
# GPU / DRM / Wayland KMS
CONFIG_DRM=y
CONFIG_DRM_KMS_HELPER=y
CONFIG_DRM_FBDEV_EMULATION=y
CONFIG_DRM_I915=m
CONFIG_DRM_XE=m
CONFIG_DRM_AMDGPU=m
CONFIG_DRM_VIRTIO_GPU=y
CONFIG_DRM_SIMPLEDRM=y

# Storage & Live USB Boot
CONFIG_BLK_DEV_NVME=y
CONFIG_SATA_AHCI=y
CONFIG_USB_XHCI_HCD=y
CONFIG_USB_EHCI_HCD=y
CONFIG_USB_STORAGE=y
CONFIG_UAS=y
CONFIG_VIRTIO_BLK=y
CONFIG_VIRTIO_PCI=y
CONFIG_EXT4_FS=y
CONFIG_VFAT_FS=y
CONFIG_ISO9660_FS=y

# Networking & Wi-Fi (Built as modules + linux-firmware blobs)
CONFIG_CFG80211=m
CONFIG_MAC80211=m
CONFIG_IWLWIFI=m
CONFIG_IWLMVM=m
CONFIG_RTW88=m
CONFIG_RTW89=m
CONFIG_ATH10K=m
CONFIG_ATH11K=m
CONFIG_R8169=m
CONFIG_E1000E=m
CONFIG_VIRTIO_NET=y

# Firewall & Container / Browser Sandboxing
CONFIG_NF_TABLES=y
CONFIG_NF_TABLES_INET=y
CONFIG_NFT_CT=y
CONFIG_NETFILTER_XTABLES=y
CONFIG_USER_NS=y
CONFIG_PID_NS=y
CONFIG_NET_NS=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
```

---

## 5. Subsystems Explicitly Stripped (Bloat Removal)

Turning these off cuts kernel compile time in half, shrinks `bzImage`, and reduces attack surface:

```kconfig
# Disabled Legacy / Enterprise / Unneeded Subsystems
# CONFIG_HAMRADIO is not set
# CONFIG_CAN is not set
# CONFIG_INFINIBAND is not set
# CONFIG_ISDN is not set
# CONFIG_FDDI is not set
# CONFIG_HIPPI is not set
# CONFIG_ARCNET is not set
# CONFIG_CEPH_FS is not set
# CONFIG_CIFS is not set
# CONFIG_NFS_FS is not set
# CONFIG_OCFS2_FS is not set
# CONFIG_GFS2_FS is not set
# CONFIG_XFS_FS is not set
# CONFIG_BTRFS_FS is not set
# CONFIG_MEDIA_SUPPORT is not set
# CONFIG_FB_MATROX is not set
# CONFIG_FB_RIVA is not set
# CONFIG_SOUND_OSS_CORE is not set
```

*(Note: Keep `CONFIG_SND_HDA_INTEL` and `CONFIG_SND_SOC` enabled if laptop speaker/headphone audio is desired for Chrome video playback.)*

---

## 6. Merging & Building the Kernel Fragment (In CI)

```bash
cd linux-6.12.*
make x86_64_defconfig
./scripts/kconfig/merge_config.sh -m .config ../kernel/devforge.config
make olddefconfig
make -j$(nproc) bzImage modules
```
