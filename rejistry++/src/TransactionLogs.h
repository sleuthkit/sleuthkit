/*
 *
 * The Sleuth Kit
 *
 * Copyright 2026 Sleuth Kit Labs, LLC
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
 * \file TransactionLogs.h
 * Applies a Registry hive's transaction logs to the hive.
 */
#ifndef _REJISTRY_TRANSACTIONLOGS_H
#define _REJISTRY_TRANSACTIONLOGS_H

#include <cstddef>
#include <cstdint>
#include <vector>

// Local includes
#include "ByteBuffer.h"

namespace Rejistry {

    /**
     * Windows writes a change to a hive's transaction logs (the .LOG1 and .LOG2 files next to the hive) first, and to
     * the hive file later. TransactionLogs applies the logged changes to a hive in memory, as Windows does when it loads
     * a hive file that is not up to date.
     *
     * It reads the log format of Windows 8.1 and later. Logs in the older format are ignored, and so are logs whose
     * header has another time than the hive's, because they belong to another hive. Many newer hives have no time in the
     * header, so another hive's logs are not recognized if both have none. A hive with a wrong header checksum, which
     * Windows repairs from its logs, is left as it is.
     */
    class TransactionLogs {
    public:
        struct Result {
            size_t entriesApplied;
            uint32_t firstSequence;     ///< Sequence number of the first entry applied, if any was
            uint32_t lastSequence;      ///< Sequence number of the last entry applied, if any was
        };

        /**
         * Can the hive file be missing changes that apply() would add from its logs?
         * @param hive The bytes of the hive file.
         * @returns true if the header is intact and says that not all changes were written to the file.
         */
        static bool isNeeded(const ByteBuffer::ByteArray& hive);

        /**
         * Apply the changes in a hive's transaction logs to the hive. The hive's header is updated to say that it is
         * up to date. The hive is not changed if it doesn't need its logs, if they have no changes for it, or if some of
         * the changes between the hive and the newest log entry are missing.
         * @param hive The bytes of the hive file. It grows if the logs have data past its end.
         * @param logs The bytes of the hive's log files, in any order.
         * @returns which log entries were applied.
         * @throws std::bad_alloc if memory can't be allocated. The hive is then not changed.
         */
        static Result apply(ByteBuffer::ByteArray& hive, const std::vector<ByteBuffer::ByteArray>& logs);

    private:
        TransactionLogs();
    };
};

#endif
