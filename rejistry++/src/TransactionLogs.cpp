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
 * \file TransactionLogs.cpp
 *
 */

#include <algorithm>
#include <cstring>
#include <utility>

// Local includes
#include "TransactionLogs.h"

namespace Rejistry {

    namespace {
        // A hive file and a log file start with the same header. The hive's data follows it at 4096, the log's entries
        // at 512.
        const size_t HIVE_DATA_OFFSET = 4096;
        const size_t LOG_ENTRIES_OFFSET = 512;

        const size_t HEADER_SEQ1_OFFSET = 0x4;
        const size_t HEADER_SEQ2_OFFSET = 0x8;
        const size_t HEADER_TIME_OFFSET = 0xC;
        const size_t HEADER_FILE_TYPE_OFFSET = 0x1C;
        const size_t HEADER_DATA_SIZE_OFFSET = 0x28;
        const size_t HEADER_CHECKSUM_OFFSET = 0x1FC;
        const uint32_t HEADER_MAGIC = 0x66676572;           // "regf"
        const uint32_t FILE_TYPE_LOG_ENTRIES = 6;           // A log in the format of Windows 8.1 and later

        // A log entry has a header, a (hive data offset, size) pair for each page, and then the pages' bytes.
        const size_t ENTRY_SIZE_OFFSET = 0x4;
        const size_t ENTRY_SEQUENCE_OFFSET = 0xC;
        const size_t ENTRY_DATA_SIZE_OFFSET = 0x10;
        const size_t ENTRY_PAGE_COUNT_OFFSET = 0x14;
        const size_t ENTRY_BODY_HASH_OFFSET = 0x18;         // Of everything after the entry's header
        const size_t ENTRY_HEADER_HASH_OFFSET = 0x20;       // Of the header up to here
        const size_t ENTRY_HEADER_SIZE = 0x28;
        const size_t PAGE_REFERENCE_SIZE = 8;
        const uint32_t ENTRY_MAGIC = 0x454C7648;            // "HvLE"
        const uint32_t ENTRY_SIZE_UNIT = 512;
        const uint32_t DATA_SIZE_UNIT = 4096;

        struct Page {
            uint32_t offset;            // In the hive's data
            uint32_t size;
            const uint8_t * bytes;      // In the log
        };

        struct Entry {
            uint32_t sequence;
            uint32_t dataSize;          // Of the hive's data once the entry is applied
            std::vector<Page> pages;
        };

        struct Log {
            uint32_t firstSequence;
            std::vector<Entry> entries;
        };

        uint32_t getUInt32(const uint8_t * bytes) {
            uint32_t value;
            memcpy(&value, bytes, sizeof(value));
            return value;
        }

        uint64_t getUInt64(const uint8_t * bytes) {
            uint64_t value;
            memcpy(&value, bytes, sizeof(value));
            return value;
        }

        void setUInt32(uint8_t * bytes, const uint32_t value) {
            memcpy(bytes, &value, sizeof(value));
        }

        // Sequence numbers can wrap around, so they are compared by their distance.
        bool isBefore(const uint32_t sequence, const uint32_t other) {
            return static_cast<int32_t>(sequence - other) < 0;
        }

        uint32_t getHeaderChecksum(const uint8_t * header) {
            uint32_t checksum = 0;
            for (size_t offset = 0; offset < HEADER_CHECKSUM_OFFSET; offset += sizeof(checksum)) {
                checksum ^= getUInt32(header + offset);
            }
            if (checksum == 0) {
                return 1;
            }
            return (checksum == 0xFFFFFFFF) ? 0xFFFFFFFE : checksum;
        }

        bool isHeaderIntact(const uint8_t * header) {
            return getUInt32(header) == HEADER_MAGIC &&
                getUInt32(header + HEADER_CHECKSUM_OFFSET) == getHeaderChecksum(header);
        }

        uint32_t rotateLeft(const uint32_t value, const int bits) {
            return (value << bits) | (value >> (32 - bits));
        }

        // The Marvin32 hash, with the seed that Windows uses for log entries.
        uint64_t getHash(const uint8_t * bytes, const size_t length) {
            uint32_t low = 0x7A4E55C5;
            uint32_t high = 0x82EF4D88;
            auto mix = [&low, &high](const uint32_t value) {
                low += value;
                high ^= low;
                low = rotateLeft(low, 20) + high;
                high = rotateLeft(high, 9) ^ low;
                low = rotateLeft(low, 27) + high;
                high = rotateLeft(high, 19);
            };

            size_t offset = 0;
            for (; length - offset >= sizeof(uint32_t); offset += sizeof(uint32_t)) {
                mix(getUInt32(bytes + offset));
            }

            // The bytes that are left, followed by 0x80
            uint32_t last = 0x80;
            for (size_t left = length - offset; left > 0; --left) {
                last = (last << 8) | bytes[offset + left - 1];
            }
            mix(last);
            mix(0);
            return (static_cast<uint64_t>(high) << 32) | low;
        }

        /**
         * Read the log entry that starts at the given offset.
         * @param maxDataSize The largest size that the entry may give the hive's data.
         * @returns false if there is no intact entry there.
         */
        bool readEntry(const ByteBuffer::ByteArray& log, const size_t offset, const uint64_t maxDataSize, Entry& entry, size_t& entrySize) {
            const size_t available = log.size() - offset;
            if (available < ENTRY_HEADER_SIZE) {
                return false;
            }

            const uint8_t * header = &log[offset];
            entrySize = getUInt32(header + ENTRY_SIZE_OFFSET);
            if (getUInt32(header) != ENTRY_MAGIC || entrySize < ENTRY_HEADER_SIZE || entrySize % ENTRY_SIZE_UNIT != 0 || entrySize > available) {
                return false;
            }
            if (getUInt64(header + ENTRY_HEADER_HASH_OFFSET) != getHash(header, ENTRY_HEADER_HASH_OFFSET) ||
                getUInt64(header + ENTRY_BODY_HASH_OFFSET) != getHash(header + ENTRY_HEADER_SIZE, entrySize - ENTRY_HEADER_SIZE)) {
                return false;
            }

            entry.sequence = getUInt32(header + ENTRY_SEQUENCE_OFFSET);
            entry.dataSize = getUInt32(header + ENTRY_DATA_SIZE_OFFSET);
            if (entry.dataSize == 0 || entry.dataSize % DATA_SIZE_UNIT != 0 || entry.dataSize > maxDataSize) {
                return false;
            }

            const size_t pageCount = getUInt32(header + ENTRY_PAGE_COUNT_OFFSET);
            if (pageCount > (entrySize - ENTRY_HEADER_SIZE) / PAGE_REFERENCE_SIZE) {
                return false;
            }
            entry.pages.reserve(pageCount);
            size_t pageOffset = ENTRY_HEADER_SIZE + pageCount * PAGE_REFERENCE_SIZE;
            for (size_t i = 0; i < pageCount; ++i) {
                const uint8_t * reference = header + ENTRY_HEADER_SIZE + i * PAGE_REFERENCE_SIZE;
                const Page page = { getUInt32(reference), getUInt32(reference + 4), header + pageOffset };
                if (page.size > entrySize - pageOffset || page.offset > entry.dataSize || page.size > entry.dataSize - page.offset) {
                    return false;
                }
                entry.pages.push_back(page);
                pageOffset += page.size;
            }
            return true;
        }

        // A log's header has the same time as the header of its hive. Windows, too, ignores a log with another time.
        bool isUsableLog(const ByteBuffer::ByteArray& log, const ByteBuffer::ByteArray& hive) {
            return log.size() >= LOG_ENTRIES_OFFSET && isHeaderIntact(&log[0]) &&
                getUInt32(&log[HEADER_FILE_TYPE_OFFSET]) == FILE_TYPE_LOG_ENTRIES &&
                getUInt64(&log[HEADER_TIME_OFFSET]) == getUInt64(&hive[HEADER_TIME_OFFSET]);
        }

        /**
         * Read a usable log's entries, up to the first one that is damaged or out of sequence. What follows it is left
         * over from an earlier use of the log.
         * @param maxDataSize The largest size that an entry may give the hive's data.
         */
        Log readLog(const ByteBuffer::ByteArray& log, const uint64_t maxDataSize) {
            Log result = {};
            result.firstSequence = getUInt32(&log[HEADER_SEQ1_OFFSET]);

            size_t offset = LOG_ENTRIES_OFFSET;
            uint32_t sequence = result.firstSequence;
            Entry entry = {};
            size_t entrySize = 0;
            while (readEntry(log, offset, maxDataSize, entry, entrySize) && entry.sequence == sequence) {
                result.entries.push_back(std::move(entry));
                entry = Entry();
                offset += entrySize;
                ++sequence;
            }
            return result;
        }
    };

    bool TransactionLogs::isNeeded(const ByteBuffer::ByteArray& hive) {
        return hive.size() >= HIVE_DATA_OFFSET && isHeaderIntact(&hive[0]) &&
            getUInt32(&hive[HEADER_SEQ1_OFFSET]) != getUInt32(&hive[HEADER_SEQ2_OFFSET]);
    }

    TransactionLogs::Result TransactionLogs::apply(ByteBuffer::ByteArray& hive, const std::vector<ByteBuffer::ByteArray>& logs) {
        Result result = {};
        if (!isNeeded(hive)) {
            return result;
        }

        // A hive only grows by data that is in its logs. An entry can count data that the other log added.
        uint64_t maxDataSize = hive.size() - HIVE_DATA_OFFSET;
        for (const auto& log : logs) {
            if (isUsableLog(log, hive)) {
                maxDataSize += log.size();
            }
        }

        std::vector<Log> readLogs;
        for (const auto& log : logs) {
            if (isUsableLog(log, hive)) {
                readLogs.push_back(readLog(log, maxDataSize));
            }
        }
        // Windows switches between the two logs, so either can have the older entries.
        std::stable_sort(readLogs.begin(), readLogs.end(), [](const Log& a, const Log& b) {
            return isBefore(a.firstSequence, b.firstSequence);
        });

        // Skip the entries that the hive already has. The first log can start later than the hive file's number, because
        // Windows writes the hive file many times before it updates that number. The newer log starts where the older one
        // ends, or at the hive file's number if the older log is from before it. If it starts later, entries are missing.
        // That happens when the files are read while Windows uses the hive. Windows would apply only the newer log, which
        // can leave keys that point to data from the missing entries, so nothing is applied.
        std::vector<const Entry *> entries;
        uint32_t nextSequence = getUInt32(&hive[HEADER_SEQ2_OFFSET]);
        for (size_t i = 0; i < readLogs.size(); ++i) {
            if (i > 0 && isBefore(nextSequence, readLogs[i].firstSequence)) {
                return result;
            }
            for (const auto& entry : readLogs[i].entries) {
                if (!isBefore(entry.sequence, nextSequence)) {
                    entries.push_back(&entry);
                    nextSequence = entry.sequence + 1;
                }
            }
        }
        if (entries.empty()) {
            return result;
        }

        size_t newSize = hive.size();
        for (const Entry * entry : entries) {
            newSize = std::max(newSize, HIVE_DATA_OFFSET + entry->dataSize);
        }

        // Nothing after this can fail, so the hive is changed either completely or not at all.
        hive.resize(newSize);
        for (const Entry * entry : entries) {
            for (const auto& page : entry->pages) {
                if (page.size > 0) {
                    memcpy(&hive[HIVE_DATA_OFFSET + page.offset], page.bytes, page.size);
                }
            }
        }

        result.entriesApplied = entries.size();
        result.firstSequence = entries.front()->sequence;
        result.lastSequence = entries.back()->sequence;
        setUInt32(&hive[HEADER_SEQ1_OFFSET], result.lastSequence);
        setUInt32(&hive[HEADER_SEQ2_OFFSET], result.lastSequence);
        setUInt32(&hive[HEADER_DATA_SIZE_OFFSET], entries.back()->dataSize);
        setUInt32(&hive[HEADER_CHECKSUM_OFFSET], getHeaderChecksum(&hive[0]));
        return result;
    }
};
