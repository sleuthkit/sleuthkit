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
 * \file DBIndirectRecord.h
 *
 */
#ifndef _REJISTRY_DBINDIRECTRECORD_H
#define _REJISTRY_DBINDIRECTRECORD_H

#include <cstdint>
#include <memory>
#include <string>

// Local includes
#include "Record.h"
#include "RegistryByteBuffer.h"

namespace Rejistry {

    /**
     */
    class DBIndirectRecord : public Record {
    public:
        typedef std::unique_ptr<DBIndirectRecord> DBIndirectRecordPtr;

        DBIndirectRecord(RegistryByteBuffer * buf, uint32_t offset) : Record(buf, offset) {}
        
        virtual ~DBIndirectRecord() {}

        /** The most data bytes one segment holds. */
        static const uint32_t DB_DATA_SIZE = 0x3FD8;

        /**
         * Fetches the data of the segments this indirect block lists. The
         * result is shorter than length when the segments hold less: reading
         * stops at a segment that is too short or, after the first, whose cell
         * can't be read, and the data before it is kept.
         * @param length The number of bytes to read.
         * @param maxSegments The most segments to read. No more are read than
         * the list's own cell holds.
         * @returns The bytes read, never more than length or the hive's size.
         * @throws RegistryParseException if the first segment can't be read.
         */
        ByteBuffer::ByteArray getData(uint32_t length, uint32_t maxSegments) const;

    private:
        static const uint16_t OFFSET_LIST_OFFSET = 0x00;
        static const uint32_t LIST_ENTRY_SIZE = 0x4;

        DBIndirectRecord() {};
        DBIndirectRecord(const DBIndirectRecord &);
        DBIndirectRecord& operator=(const DBIndirectRecord &);
    };
};

#endif
