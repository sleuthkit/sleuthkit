/*
 *
 * The Sleuth Kit
 *
 * Copyright 2013-2015 Basis Technology Corp.
 * Contact: carrier <at> sleuthkit <dot> org
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This is a C++ port of the Rejistry library developed by Willi Ballenthin.
 * See https://github.com/williballenthin/Rejistry for the original Java version.
 */

/**
 * \file DBIndirectRecord.cpp
 *
 */
#include<algorithm>
#include <memory>

// Local includes
#include "DBIndirectRecord.h"
#include "REGFHeader.h"
#include "Cell.h"
#include "RejistryException.h"

namespace Rejistry {

    ByteBuffer::ByteArray DBIndirectRecord::getData(uint32_t length, uint32_t maxSegments) const {
        uint32_t inCell = 0;
        if (entriesInCell(OFFSET_LIST_OFFSET, LIST_ENTRY_SIZE, inCell) && inCell > 0) {
            maxSegments = std::min(maxSegments, inCell);
        }

        // Each segment is a cell of its own, so a value can't be larger than
        // the hive, even when a damaged list names the same segment many times.
        const uint64_t segmentSize = DB_DATA_SIZE;
        uint64_t limit = std::min<uint64_t>(length, maxSegments * segmentSize);
        limit = std::min<uint64_t>(limit, _buf->size());

        std::vector<uint8_t> data;
        data.reserve((size_t)limit);

        for (uint32_t index = 0; index < maxSegments && data.size() < limit; ++index) {
            const uint32_t size = (uint32_t)std::min<uint64_t>(segmentSize, limit - data.size());

            std::vector<uint8_t> segment;
            try {
                uint32_t offset = getDWord(OFFSET_LIST_OFFSET + (index * LIST_ENTRY_SIZE));
                segment = Cell(_buf, REGFHeader::FIRST_HBIN_OFFSET + offset).getDataPrefix(size);
            }
            catch (RegistryParseException&) {
                if (data.empty()) {
                    throw;
                }
                break;
            }

            data.insert(data.end(), segment.begin(), segment.end());
            if (segment.size() < size) {
                // The data of the segments after a short one would land at the
                // wrong offsets.
                break;
            }
        }

        return data;
    }

};
