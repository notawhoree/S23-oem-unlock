/*
 * UEFI DXE driver for the S23U toolsfv unlock chain (full DYI3 FV variant).
 * Uses the full DYI3 inner FV (LinuxLoader + Odin + Cryptest + QuestSOD +
 * QuestUSB) so Download/Odin mode keeps working.
 *
 * Root cause found: DxeCore's CoreInstallMultipleProtocolInterfaces rejects
 * a second DevicePath equal to an already-installed one (EFI_ALREADY_STARTED).
 * QcomBds MountFVFromBuffer gives every FV a DevicePath containing its
 * FvNameGuid, so a second FV named 046fae99 (DYI3) can never be mounted while
 * the stock 046fae99 FV handle exists.
 *
 * Fix: the driver mounts the DYI3 inner FV itself.
 *  1. Find the dummy tools FV (c4be3b58) via its FVB handle + DevicePath and
 *     get its RAM base via FVB GetPhysicalAddress.
 *  2. The build embeds the raw full DYI3 inner FV (0x3b7000, name 046fae99,
 *     containing LinuxLoader, Odin, Cryptest, QuestSOD, QuestUSB) inside
 *     the dummy FV at offset 0x10000. Read it from dummy_base + 0x10000.
 *  3. Zero the DevicePath FvName GUID of the stock 046fae99 FV2 handle(s).
 *     This both hides stock from LaunchAppFromGuidedFv and frees the
 *     DevicePath so our new FV handle can be installed.
 *  4. Install our own FVB protocol + PIWG DevicePath (046fae99) for the
 *     embedded DYI3 FV. DxeCore's NotifyFwVolBlock then installs FV2 on the
 *     same handle synchronously (our FVB is memory-mapped, FvCheck passes).
 *  5. Clear the PMIC PON soft-spare reset reason (0x41 -> 0).
 *
 * Diagnostic Stall bits (50 ms units):
 *   50  entry
 *   100 dummy FV (c4be3b58) base found via FVB GetPhysicalAddress
 *   200 embedded DYI3 FV validated at dummy_base+0x10000
 *   400 stock 046fae99 DevicePath GUID zeroed
 *   800 InstallMultipleProtocolInterfaces returned EFI_SUCCESS
 *  1600 new handle has FV2 protocol attached
 */
typedef unsigned char UINT8;
typedef unsigned short UINT16;
typedef unsigned int UINT32;
typedef unsigned long long UINT64;

typedef struct {
  UINT32 Data1;
  UINT16 Data2;
  UINT16 Data3;
  UINT8 Data4[8];
} GUID;

static const GUID gFv2Guid = {
  0x220e73b6, 0x6bdb, 0x4413, {0x84, 0x05, 0xb9, 0x74, 0xb1, 0x08, 0x61, 0x9a}
};
static const GUID gFvbGuid = {
  0x8f644fa9, 0xe850, 0x4db1, {0x9c, 0xe2, 0x0b, 0x44, 0x69, 0x8e, 0x8d, 0xa4}
};
static const GUID gDevicePathGuid = {
  0x09576e91, 0x6d3f, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}
};
static const GUID gPmicPwrOnGuid = {
  0x9ba45b66, 0xefa4, 0x441c, {0xa3, 0xe4, 0xed, 0x22, 0x24, 0x78, 0x6b, 0xe2}
};
static const GUID gAblFvGuid = {
  0x046fae99, 0xcf2e, 0x49ed, {0xa6, 0xa8, 0xa1, 0x48, 0x8b, 0x7e, 0x80, 0xd3}
};
static const GUID gToolsFvGuid = {
  0xc4be3b58, 0x1c19, 0x4881, {0xb1, 0x01, 0x8d, 0x02, 0xfc, 0xe6, 0x70, 0x8b}
};

static const GUID gBlockIoGuid = {
  0x964e5b21, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}
};

typedef UINT64 (*LocateHandleBufferFn)(
  UINT32 SearchType, const GUID *Protocol, void *SearchKey,
  UINT64 *BufferSize, void ***Buffer);
typedef UINT64 (*HandleProtocolFn)(void *Handle, const GUID *Protocol, void **Interface);
typedef UINT64 (*LocateProtocolFn)(const GUID *Protocol, void *Registration, void **Interface);
typedef void (*FreePoolFn)(void *Buffer);
typedef void (*StallFn)(UINT64 Microseconds);
typedef UINT64 (*GetPhysicalAddressFvbFn)(void *This, UINT64 *Address);
typedef UINT64 (*SetSpareRegFn)(UINT32 PmicDeviceIndex, UINT32 SpareReg, UINT8 SetValue, UINT8 Mask);
typedef UINT64 (*InstallMultiFn)(
  void **Handle, const GUID *P1, void *I1, const GUID *P2, void *I2, void *End);

typedef UINT64 (*BlockReadFn)(void *This, UINT32 MediaId, UINT64 Lba, UINT64 BufferSize, void *Buffer);
typedef UINT64 (*BlockWriteFn)(void *This, UINT32 MediaId, UINT64 Lba, UINT64 BufferSize, void *Buffer);
typedef UINT64 (*BlockFlushFn)(void *This);

typedef struct {
  UINT64 (*GetAttributes)(void *This, void *Attributes);
  UINT64 (*SetAttributes)(void *This, void *Attributes);
  UINT64 (*GetPhysicalAddress)(void *This, UINT64 *Address);
  UINT64 (*GetBlockSize)(void *This, UINT64 Lba, UINT64 *BlockSize, UINT64 *NumberOfBlocks);
  UINT64 (*Read)(void *This, UINT64 Lba, UINT64 Offset, UINT64 *NumBytes, void *Buffer);
  UINT64 (*Write)(void);
  UINT64 (*EraseBlocks)(void);
  void *ParentHandle;
} FVB_PROTO;

#define EFI_UNSUPPORTED     0x8000000000000003ULL
#define EFI_INVALID_PARAM   0x8000000000000002ULL
#define EFI_BAD_BUFFER_SIZE 0x8000000000000004ULL
#define DYI3_FV_LENGTH      0x3b7000ULL
#define DYI3_EMBED_OFFSET   0x10000ULL
#define DYI3_BLOCK_SIZE     0x1000ULL
#define DYI3_NUM_BLOCKS     (DYI3_FV_LENGTH / DYI3_BLOCK_SIZE)
#define PARAM_PARTITION_BYTES (2560ULL * 4096ULL)

static UINT64 gDyi3FvBase = 0;
static UINT8 gNewDp[24];
static FVB_PROTO gNewFvb;
static void *gNewHandle = 0;

static int guid_eq(const UINT8 *a, const UINT8 *b)
{
  UINT32 i;
  for (i = 0; i < 16; i++) {
    if (a[i] != b[i]) return 0;
  }
  return 1;
}

static void zero_guid(UINT8 *g)
{
  UINT32 i;
  for (i = 0; i < 16; i++) g[i] = 0;
}

static UINT8 *fv_name_node(void *handle, HandleProtocolFn handle_protocol, const GUID *dp_guid)
{
  void *dp = 0;
  UINT8 *node;
  UINT32 guard = 0;

  if (!handle_protocol) return 0;
  if (handle_protocol(handle, dp_guid, &dp) != 0 || !dp) return 0;
  node = (UINT8 *)dp;
  while (guard < 64) {
    UINT8 type = node[0];
    UINT8 sub = node[1];
    UINT32 len = (UINT32)node[2] | ((UINT32)node[3] << 8);
    guard++;
    if (type == 0x7f && sub == 0xff) break;
    if (len < 4) break;
    if (type == 0x04 && sub == 0x07) {
      return node + 4;
    }
    node += len;
  }
  return 0;
}

/* ---- FVB protocol implementation for the embedded DYI3 FV ---- */
static UINT64 my_fvb_get_attributes(void *This, void *Attributes)
{
  (void)This;
  if (!Attributes) return EFI_INVALID_PARAM;
  *(volatile UINT32 *)Attributes = 0x0003FEFFU;
  return 0;
}

static UINT64 my_fvb_set_attributes(void *This, void *Attributes)
{
  (void)This; (void)Attributes;
  return EFI_UNSUPPORTED;
}

static UINT64 my_fvb_get_physical_address(void *This, UINT64 *Address)
{
  (void)This;
  if (!Address) return EFI_INVALID_PARAM;
  *Address = gDyi3FvBase;
  return 0;
}

static UINT64 my_fvb_get_block_size(
  void *This, UINT64 Lba, UINT64 *BlockSize, UINT64 *NumberOfBlocks)
{
  (void)This;
  if (!BlockSize || !NumberOfBlocks || Lba >= DYI3_NUM_BLOCKS) return EFI_INVALID_PARAM;
  *BlockSize = DYI3_BLOCK_SIZE;
  *NumberOfBlocks = DYI3_NUM_BLOCKS - Lba;
  return 0;
}

static UINT64 my_fvb_read(
  void *This, UINT64 Lba, UINT64 Offset, UINT64 *NumBytes, void *Buffer)
{
  UINT64 want, n, i;
  const UINT8 *src;
  UINT8 *dst;
  (void)This;
  if (!NumBytes || !Buffer) return EFI_INVALID_PARAM;
  if (Lba >= DYI3_NUM_BLOCKS || Offset >= DYI3_BLOCK_SIZE) {
    *NumBytes = 0;
    return EFI_BAD_BUFFER_SIZE;
  }
  want = *NumBytes;
  n = DYI3_BLOCK_SIZE - Offset;
  if (want < n) n = want;
  src = (const UINT8 *)(gDyi3FvBase + Lba * DYI3_BLOCK_SIZE + Offset);
  dst = (UINT8 *)Buffer;
  for (i = 0; i < n; i++) dst[i] = src[i];
  *NumBytes = n;
  if (n == want) return 0;
  return EFI_BAD_BUFFER_SIZE;
}

static UINT64 my_fvb_unsupported(void)
{
  return EFI_UNSUPPORTED;
}


static UINT8 gParamSector[4096] __attribute__((aligned(4096)));
static UINT8 gStateSector[4096] __attribute__((aligned(4096)));
static UINT8 gGptHeader[4096] __attribute__((aligned(4096)));
static UINT8 gGptEntries[65536] __attribute__((aligned(4096)));

#define PARAM_START_LBA_4K    15116ULL
#define PARAM_BLOCK_COUNT_4K  2560ULL
#define PARAM_STATE_OFFSET    0x400000ULL
#define RL_MAGIC              0x504F4C52U  /* "RLOP" */
#define RL_VERSION            1U
#define DIAG_SLOTS            8

typedef struct {
  void *bio;
  UINT8 *media;
  UINT32 media_id;
  UINT32 block_size;
  UINT64 last_block;
  BlockReadFn read_blocks;
  BlockWriteFn write_blocks;
  BlockFlushFn flush_blocks;
} BLOCK_DEV;

typedef struct {
  BLOCK_DEV dev;
  UINT64 base_lba;
  UINT8 kind;
} PARAM_DEV;

typedef struct {
  PARAM_DEV part;
  PARAM_DEV raw;
  int have_part;
  int have_raw;
} PARAM_CTX;

typedef struct {
  UINT32 magic;
  UINT16 version;
  UINT8 marker;
  UINT8 next;
  UINT8 used;
  UINT8 pad[3];
  UINT8 rec[DIAG_SLOTS][8];
} RL_STATE;

static UINT32 rd_le32(const UINT8 *p)
{
  return (UINT32)p[0] | ((UINT32)p[1] << 8) |
         ((UINT32)p[2] << 16) | ((UINT32)p[3] << 24);
}

static UINT64 rd_le64(const UINT8 *p)
{
  return (UINT64)rd_le32(p) | ((UINT64)rd_le32(p + 4) << 32);
}

static int guid_is_zero(const UINT8 *p)
{
  UINT32 i;
  for (i = 0; i < 16; i++) {
    if (p[i]) return 0;
  }
  return 1;
}

static int block_probe(void *handle, HandleProtocolFn handle_protocol, BLOCK_DEV *dev)
{
  void *bio = 0;
  UINT8 *bp;
  UINT8 *media;

  if (!handle_protocol || !dev) return 0;
  if (handle_protocol(handle, &gBlockIoGuid, &bio) != 0 || !bio) return 0;
  bp = (UINT8 *)bio;
  media = *(UINT8 **)(bp + 8);
  if (!media) return 0;
  if (!media[5] || media[7]) return 0; /* MediaPresent && !ReadOnly */

  dev->bio = bio;
  dev->media = media;
  dev->media_id = rd_le32(media);
  dev->block_size = rd_le32(media + 12);
  dev->last_block = rd_le64(media + 24);
  dev->read_blocks = *(BlockReadFn *)(bp + 24);
  dev->write_blocks = *(BlockWriteFn *)(bp + 32);
  dev->flush_blocks = *(BlockFlushFn *)(bp + 40);
  if (!dev->read_blocks) return 0;
  return 1;
}

static int handle_is_param(void *handle, HandleProtocolFn handle_protocol, BLOCK_DEV *out)
{
  BLOCK_DEV dev;
  void *dp = 0;
  UINT8 *node;
  UINT32 guard = 0;

  if (!block_probe(handle, handle_protocol, &dev)) return 0;
  /* PartitionDxe exposes the 10 MiB param partition as 512-byte blocks
   * (BlockSize=512, LastBlock=20479), while a raw 4K view is 4096/2559.
   * Accept either geometry as long as the partition is exactly 10 MiB. */
  if (dev.block_size != 512 && dev.block_size != 4096) return 0;
  if (dev.last_block != (PARAM_PARTITION_BYTES / (UINT64)dev.block_size) - 1) return 0;

  if (handle_protocol(handle, &gDevicePathGuid, &dp) != 0 || !dp) return 0;
  node = (UINT8 *)dp;
  while (guard < 64) {
    UINT8 type = node[0];
    UINT8 sub = node[1];
    UINT32 len = (UINT32)node[2] | ((UINT32)node[3] << 8);
    guard++;
    if (type == 0x7f && sub == 0xff) break;
    if (len < 4) break;
    if (type == 0x04 && sub == 0x01 && len >= 42) {
      UINT32 pnum = rd_le32(node + 4);
      UINT64 pstart = rd_le64(node + 8);
      UINT64 psize = rd_le64(node + 16);
      if (pnum == 7) {
        if (out) *out = dev;
        return 1;
      }
      if ((pstart == PARAM_START_LBA_4K || pstart == PARAM_START_LBA_4K * 8 ||
           pstart == PARAM_START_LBA_4K * 4096) &&
          (psize == PARAM_BLOCK_COUNT_4K || psize == PARAM_BLOCK_COUNT_4K * 8 ||
           psize == PARAM_BLOCK_COUNT_4K * 4096)) {
        if (out) *out = dev;
        return 1;
      }
    }
    node += len;
  }
  return 0;
}

static int gpt_entry_is_param(const UINT8 *e)
{
  if (e[56] != 'p' || e[57] != 0 || e[58] != 'a' || e[59] != 0 ||
      e[60] != 'r' || e[61] != 0 || e[62] != 'a' || e[63] != 0 ||
      e[64] != 'm' || e[65] != 0 || e[66] != 0 || e[67] != 0) {
    return 0;
  }
  return 1;
}

/* Fallback that does not depend on PartitionDxe handles: find the raw LUN
 * BlockIo device, parse its GPT and locate the "param" partition entry. */
static int raw_is_param(
  void *handle, HandleProtocolFn handle_protocol, BLOCK_DEV *out, UINT64 *start_out)
{
  BLOCK_DEV dev;
  UINT32 num, esz;
  UINT64 entry_lba, total, read_size;
  UINT32 i, matches = 0;
  UINT64 found_start = 0;

  if (!block_probe(handle, handle_protocol, &dev)) return 0;
  if (dev.block_size != 512 && dev.block_size != 4096) return 0;
  if ((dev.last_block + 1) <
      (PARAM_START_LBA_4K + PARAM_BLOCK_COUNT_4K) * 4096ULL / dev.block_size) {
    return 0;
  }
  if (dev.read_blocks(dev.bio, dev.media_id, 1, 4096, gGptHeader) != 0) return 0;
  if (gGptHeader[0] != 'E' || gGptHeader[1] != 'F' || gGptHeader[2] != 'I' ||
      gGptHeader[3] != ' ' || gGptHeader[4] != 'P' || gGptHeader[5] != 'A' ||
      gGptHeader[6] != 'R' || gGptHeader[7] != 'T') {
    return 0;
  }
  if (rd_le32(gGptHeader + 8) != 0x00010000U) return 0;
  if (rd_le32(gGptHeader + 12) < 92 || rd_le32(gGptHeader + 12) > 4096) return 0;

  entry_lba = rd_le64(gGptHeader + 72);
  num = rd_le32(gGptHeader + 80);
  esz = rd_le32(gGptHeader + 84);
  if (num == 0 || num > 256 || esz < 128 || esz > 512) return 0;
  total = (UINT64)num * esz;
  if (total > sizeof(gGptEntries)) return 0;
  read_size = (total + dev.block_size - 1) / dev.block_size * dev.block_size;
  if (read_size > sizeof(gGptEntries)) return 0;
  if (entry_lba > dev.last_block + 1) return 0;
  if (read_size / dev.block_size > dev.last_block + 1 - entry_lba) return 0;
  if (dev.read_blocks(dev.bio, dev.media_id, entry_lba, read_size, gGptEntries) != 0) {
    return 0;
  }

  for (i = 0; i < num; i++) {
    const UINT8 *e = gGptEntries + (UINT64)i * esz;
    UINT64 first, last;
    if (guid_is_zero(e)) continue;
    first = rd_le64(e + 32);
    last = rd_le64(e + 40);
    if (first > last || last > dev.last_block) continue;
    if (!gpt_entry_is_param(e)) continue;
    if (first > 0xFFFFFFFFFFFFFFFFULL / dev.block_size) continue;
    if (first * dev.block_size != PARAM_START_LBA_4K * 4096ULL) continue;
    if ((last - first + 1) * dev.block_size != PARAM_PARTITION_BYTES) continue;
    matches++;
    found_start = first;
  }
  if (matches != 1) return 0;
  if (out) *out = dev;
  if (start_out) *start_out = found_start;
  return 1;
}

static int param_read_bytes(PARAM_DEV *pd, UINT64 offset, UINT8 *buf)
{
  UINT64 lba;
  if (!pd || !pd->dev.read_blocks) return 0;
  if (pd->dev.block_size != 512 && pd->dev.block_size != 4096) return 0;
  if ((offset % (UINT64)pd->dev.block_size) != 0) return 0;
  lba = pd->base_lba + offset / (UINT64)pd->dev.block_size;
  return pd->dev.read_blocks(pd->dev.bio, pd->dev.media_id, lba, 4096, buf) == 0;
}

static int param_write_bytes(PARAM_DEV *pd, UINT64 offset, UINT8 *buf)
{
  UINT64 lba;
  if (!pd || !pd->dev.write_blocks) return 0;
  if (pd->dev.block_size != 512 && pd->dev.block_size != 4096) return 0;
  if ((offset % (UINT64)pd->dev.block_size) != 0) return 0;
  lba = pd->base_lba + offset / (UINT64)pd->dev.block_size;
  if (pd->dev.write_blocks(pd->dev.bio, pd->dev.media_id, lba, 4096, buf) != 0) {
    return 0;
  }
  if (pd->dev.flush_blocks) pd->dev.flush_blocks(pd->dev.bio);
  return 1;
}

static int ctx_read_at(PARAM_CTX *ctx, UINT64 offset, UINT8 *buf, UINT8 *path)
{
  if (ctx->have_part && param_read_bytes(&ctx->part, offset, buf)) {
    if (path) *path = 1;
    return 1;
  }
  if (ctx->have_raw && param_read_bytes(&ctx->raw, offset, buf)) {
    if (path) *path = 2;
    return 1;
  }
  return 0;
}

static int ctx_write_at(PARAM_CTX *ctx, UINT64 offset, UINT8 *buf, UINT8 *path)
{
  if (ctx->have_part && param_write_bytes(&ctx->part, offset, buf)) {
    if (path) *path = 1;
    return 1;
  }
  if (ctx->have_raw && param_write_bytes(&ctx->raw, offset, buf)) {
    if (path) *path = 2;
    return 1;
  }
  return 0;
}

static int bytes_equal(const UINT8 *a, const UINT8 *b, UINT32 n)
{
  UINT32 i;
  for (i = 0; i < n; i++) {
    if (a[i] != b[i]) return 0;
  }
  return 1;
}

static int state_valid(const RL_STATE *s)
{
  return s->magic == RL_MAGIC && s->version == RL_VERSION;
}

static int state_all_zero(const UINT8 *p, UINT32 n)
{
  UINT32 i;
  for (i = 0; i < n; i++) {
    if (p[i]) return 0;
  }
  return 1;
}

static void state_zero(UINT8 *p, UINT32 n)
{
  UINT32 i;
  for (i = 0; i < n; i++) p[i] = 0;
}

static void state_append(RL_STATE *s, const UINT8 *rec)
{
  UINT32 j;
  if (s->next >= DIAG_SLOTS) s->next = 0;
  for (j = 0; j < 8; j++) s->rec[s->next][j] = rec[j];
  s->next = (UINT8)((s->next + 1) % DIAG_SLOTS);
  if (s->used < DIAG_SLOTS) s->used++;
}

static int state_write_verified(PARAM_CTX *ctx, UINT8 *path_out)
{
  UINT8 path = 0;
  if (!ctx_write_at(ctx, PARAM_STATE_OFFSET, gStateSector, &path)) {
    if (path_out) *path_out = path;
    return 0;
  }
  if (path_out) *path_out = path;
  if (!ctx_read_at(ctx, PARAM_STATE_OFFSET, gGptHeader, 0)) return 0;
  return bytes_equal(gGptHeader, gStateSector, (UINT32)sizeof(RL_STATE));
}

/* Clear param[0:4] to 0, flush and verify by reading it back. */
static int clear_booting_now(PARAM_CTX *ctx, UINT8 *write_path, UINT8 *post_value)
{
  UINT8 path = 0;
  if (write_path) *write_path = 0;
  if (post_value) *post_value = 0xEE;
  if (!ctx_read_at(ctx, 0, gParamSector, &path)) return 0;
  if (rd_le32(gParamSector) == 0) {
    if (write_path) *write_path = path;
    if (post_value) *post_value = 0;
    return 1;
  }
  gParamSector[0] = 0;
  gParamSector[1] = 0;
  gParamSector[2] = 0;
  gParamSector[3] = 0;
  if (!ctx_write_at(ctx, 0, gParamSector, write_path)) {
    UINT8 rp = 0;
    if (ctx_read_at(ctx, 0, gParamSector, &rp)) {
      if (post_value) *post_value = (UINT8)rd_le32(gParamSector);
    }
    return 0;
  }
  if (!ctx_read_at(ctx, 0, gGptHeader, 0)) return 0;
  if (post_value) *post_value = (UINT8)rd_le32(gGptHeader);
  return rd_le32(gGptHeader) == 0;
}

static void handle_param_recovery_flag(
  LocateHandleBufferFn locate_handles,
  HandleProtocolFn handle_protocol,
  FreePoolFn free_pool)
{
  UINT64 count = 0;
  void **handles = 0;
  UINT64 i;
  PARAM_CTX ctx;
  UINT8 rec[8];
  UINT32 j;
  UINT8 state_path = 0;
  UINT8 read_path = 0;
  int state_usable = 0;
  UINT32 booting;
  RL_STATE *st;

  for (j = 0; j < 8; j++) rec[j] = 0;
  rec[0] = 0xA5;
  rec[1] = 0xFF;
  rec[2] = 0xFF;
  rec[5] = 0xFF;
  for (j = 0; j < sizeof(ctx); j++) ((UINT8 *)&ctx)[j] = 0;

  if (!locate_handles || !handle_protocol) return;
  if (locate_handles(2, &gBlockIoGuid, 0, &count, &handles) != 0 || !handles) return;

  for (i = 0; i < count; i++) {
    BLOCK_DEV dev;
    UINT64 start_lba = 0;
    if (!ctx.have_part &&
        handle_is_param(handles[i], handle_protocol, &ctx.part.dev)) {
      ctx.part.base_lba = 0;
      ctx.part.kind = 1;
      ctx.have_part = 1;
    }
    if (!ctx.have_raw &&
        raw_is_param(handles[i], handle_protocol, &dev, &start_lba)) {
      ctx.raw.dev = dev;
      ctx.raw.base_lba = start_lba;
      ctx.raw.kind = 2;
      ctx.have_raw = 1;
    }
    if (ctx.have_part && ctx.have_raw) break;
  }
  if (ctx.have_part) rec[4] |= 0x01;
  if (ctx.have_raw) rec[4] |= 0x02;
  if (!ctx.have_part && !ctx.have_raw) {
    if (free_pool) free_pool(handles);
    return;
  }

  if (!ctx_read_at(&ctx, 0, gParamSector, &read_path)) {
    if (free_pool) free_pool(handles);
    return;
  }
  rec[4] |= 0x04; /* bootingNow sector read ok */
  booting = rd_le32(gParamSector);
  rec[1] = (UINT8)(booting & 0xFF);
  rec[6] = read_path;

  if (booting != 2) {
    /* Normal boot: nothing to do. */
    if (free_pool) free_pool(handles);
    return;
  }

  /* bootingNow == 2 (PARAM_BOOT_RECOVERY_ENTER).
   * Clear it to 0 immediately before DYI3 LinuxLoader decides the boot mode,
   * so a recovery request can never turn into a recovery loop. */
  {
    UINT8 wp = 0;
    UINT8 post = 0xEE;
    int ok;
    rec[2] = 0;
    rec[3] = 7;
    ok = clear_booting_now(&ctx, &wp, &post);
    rec[4] |= 0x08;
    if (ok) rec[4] |= 0x10;
    rec[5] = post;
    rec[7] = wp;
    (void)ok;
  }

  /* Persist the diagnostic record in the unused param sector at 0x400000. */
  st = (RL_STATE *)gStateSector;
  if (ctx_read_at(&ctx, PARAM_STATE_OFFSET, gStateSector, &state_path)) {
    if (state_valid(st)) {
      state_usable = 1;
    } else if (state_all_zero(gStateSector, (UINT32)sizeof(gStateSector))) {
      state_zero(gStateSector, (UINT32)sizeof(gStateSector));
      st->magic = RL_MAGIC;
      st->version = RL_VERSION;
      state_usable = 1;
    }
  }
  if (state_usable) {
    UINT8 state_wp = 0;
    st->marker = 0;
    state_append(st, rec);
    state_write_verified(&ctx, &state_wp);
  }

  if (free_pool) free_pool(handles);
}

UINT64 DriverEntry(UINT64 ImageHandle, void *SystemTable)
{
  UINT8 *st;
  UINT8 *bs;
  LocateHandleBufferFn locate_handles;
  HandleProtocolFn handle_protocol;
  LocateProtocolFn locate_protocol;
  FreePoolFn free_pool;
  StallFn stall;
  InstallMultiFn install_multi;
  UINT64 dummy_base = 0;
  UINT64 zeroed = 0;
  UINT64 install_ok = 0;
  UINT64 fv2_attached = 0;
  UINT64 i;

  (void)ImageHandle;
  if (!SystemTable) return 0;
  st = (UINT8 *)SystemTable;
  bs = *(UINT8 **)(st + 0x60);
  if (!bs) return 0;

  locate_handles = (LocateHandleBufferFn)*(void **)(bs + 0x138);
  handle_protocol = (HandleProtocolFn)*(void **)(bs + 0x98);
  locate_protocol = (LocateProtocolFn)*(void **)(bs + 0x140);
  free_pool = (FreePoolFn)*(void **)(bs + 0x48);
  stall = (StallFn)*(void **)(bs + 0xf8);
  install_multi = (InstallMultiFn)*(void **)(bs + 0x148);

  if (stall) stall(50000); /* entry marker: 50 ms */

  /* 1. Find dummy tools FV handle (c4be3b58) and its RAM base address. */
  if (locate_handles && handle_protocol) {
    UINT64 fcount = 0;
    void **fhandles = 0;
    if (locate_handles(2, &gFvbGuid, 0, &fcount, &fhandles) == 0 && fhandles) {
      for (i = 0; i < fcount; i++) {
        UINT8 *name = fv_name_node(fhandles[i], handle_protocol, &gDevicePathGuid);
        void *fvb = 0;
        if (!name || !guid_eq(name, (const UINT8 *)&gToolsFvGuid)) continue;
        if (handle_protocol(fhandles[i], &gFvbGuid, &fvb) == 0 && fvb) {
          GetPhysicalAddressFvbFn gp = (GetPhysicalAddressFvbFn)*(void **)((UINT8 *)fvb + 0x10);
          UINT64 addr = 0;
          if (gp && gp(fvb, &addr) == 0 && addr) {
            dummy_base = addr;
            break;
          }
        }
      }
      if (free_pool) free_pool(fhandles);
    }
  }

  /* 2. Validate embedded DYI3 inner FV at dummy_base + 0x10000. */
  if (dummy_base) {
    UINT8 *p = (UINT8 *)(dummy_base + DYI3_EMBED_OFFSET);
    if (p[0x28] == '_' && p[0x29] == 'F' && p[0x2a] == 'V' && p[0x2b] == 'H' &&
        *(volatile UINT64 *)(p + 0x20) == DYI3_FV_LENGTH) {
      UINT32 ext = *(volatile UINT16 *)(p + 0x34);
      if (ext && ext + 16 <= DYI3_FV_LENGTH &&
          guid_eq(p + ext, (const UINT8 *)&gAblFvGuid)) {
        gDyi3FvBase = dummy_base + DYI3_EMBED_OFFSET;
      }
    }
  }

  /* 3. Zero DevicePath FvName GUID of stock 046fae99 FV2 handle(s). */
  if (locate_handles && handle_protocol) {
    UINT64 count = 0;
    void **handles = 0;
    if (locate_handles(2, &gFv2Guid, 0, &count, &handles) == 0 && handles) {
      for (i = 0; i < count; i++) {
        UINT8 *name = fv_name_node(handles[i], handle_protocol, &gDevicePathGuid);
        if (name && guid_eq(name, (const UINT8 *)&gAblFvGuid)) {
          zero_guid(name);
          zeroed++;
        }
      }
      if (free_pool) free_pool(handles);
    }
  }

  /* 4. Install our own FVB + PIWG DevicePath for the embedded DYI3 FV. */
  if (gDyi3FvBase && zeroed && install_multi) {
    gNewDp[0] = 0x04; /* MEDIA_DEVICE_PATH */
    gNewDp[1] = 0x07; /* MEDIA_PIWG_FW_VOL_DP */
    gNewDp[2] = 0x14; /* length 20 */
    gNewDp[3] = 0x00;
    for (i = 0; i < 16; i++) {
      gNewDp[4 + i] = ((const UINT8 *)&gAblFvGuid)[i];
    }
    gNewDp[20] = 0x7f; /* END_DEVICE_PATH_TYPE */
    gNewDp[21] = 0xff; /* END_ENTIRE_DEVICE_PATH_SUBTYPE */
    gNewDp[22] = 0x04;
    gNewDp[23] = 0x00;

    gNewFvb.GetAttributes = my_fvb_get_attributes;
    gNewFvb.SetAttributes = my_fvb_set_attributes;
    gNewFvb.GetPhysicalAddress = my_fvb_get_physical_address;
    gNewFvb.GetBlockSize = my_fvb_get_block_size;
    gNewFvb.Read = my_fvb_read;
    gNewFvb.Write = my_fvb_unsupported;
    gNewFvb.EraseBlocks = my_fvb_unsupported;
    gNewFvb.ParentHandle = 0;
    gNewHandle = 0;

    {
      UINT64 status = install_multi(
        &gNewHandle, &gFvbGuid, &gNewFvb,
        &gDevicePathGuid, &gNewDp[0], (void *)0);
      if (status == 0) {
        void *fv2p = 0;
        install_ok = 1;
        if (handle_protocol(gNewHandle, &gFv2Guid, &fv2p) == 0 && fv2p) {
          fv2_attached = 1;
        }
      }
    }
  }

  if (stall) {
    if (dummy_base) stall(100000);
    if (gDyi3FvBase) stall(200000);
    if (zeroed) stall(400000);
    if (install_ok) stall(800000);
    if (fv2_attached) stall(1600000);
  }

  if (locate_protocol) {
    void *pwr = 0;
    if (locate_protocol(&gPmicPwrOnGuid, 0, &pwr) == 0 && pwr) {
      SetSpareRegFn set_spare = (SetSpareRegFn)*(void **)((UINT8 *)pwr + 0x28);
      if (set_spare) {
        set_spare(0, 3, 0, 0xFE);
      }
    }
  }

  /* If bootingNow == 2 (PARAM_BOOT_RECOVERY_ENTER), clear it to 0 and verify
   * the readback before DYI3 LinuxLoader reads it, preventing a recovery loop. */
  handle_param_recovery_flag(locate_handles, handle_protocol, free_pool);

  return 0;
}
