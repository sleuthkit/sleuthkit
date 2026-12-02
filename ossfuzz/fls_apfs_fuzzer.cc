// Copyright 2021 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// APFS pool + file system fls fuzz target: opens the image as an APFS pool,
// extracts the pool image and walks the file system. Migrated from the
// develop branch ossfuzz/ harness, adapted to the 4.1x image API.

#include <stddef.h>
#include <stdint.h>

#include <memory>

#include "tsk/tsk_tools_i.h"
#include "tsk/fs/tsk_fs.h"
#include "tsk/pool/tsk_pool.h"
#include "mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::unique_ptr<TSK_IMG_INFO, decltype(&tsk_img_close)> img{
      mem_open(data, size), tsk_img_close};
  if (!img) {
    return 0;
  }

  std::unique_ptr<const TSK_POOL_INFO, decltype(&tsk_pool_close)> pool{
      tsk_pool_open_img_sing(img.get(), 0, TSK_POOL_TYPE_APFS), tsk_pool_close};
  if (!pool) {
    return 0;
  }

  if (pool->vol_list == nullptr) {
    return 0;
  }

  // Walk every volume the pool reports instead of only the first one, so
  // multi-volume container layouts are fully exercised.
  for (TSK_POOL_VOLUME_INFO *vol = pool->vol_list; vol; vol = vol->next) {
    std::unique_ptr<TSK_IMG_INFO, decltype(&tsk_img_close)> pool_img{
        pool->get_img_info(pool.get(), static_cast<TSK_DADDR_T>(vol->block)),
        tsk_img_close};
    if (!pool_img) {
      continue;
    }

    std::unique_ptr<TSK_FS_INFO, decltype(&tsk_fs_close)> fs{
        tsk_fs_open_img_decrypt(pool_img.get(), 0, TSK_FS_TYPE_APFS_DETECT, ""),
        tsk_fs_close};

    if (fs) {
      tsk_fs_fls(fs.get(),
                 (TSK_FS_FLS_FLAG_ENUM)(TSK_FS_FLS_FULL | TSK_FS_FLS_FILE |
                                       TSK_FS_FLS_DIR),
                 fs->root_inum, TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    }
  }

  return 0;
}
