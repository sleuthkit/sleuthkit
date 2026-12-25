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
 * \file ValueListRecord.h
 *
 */
#ifndef _REJISTRY_VALUELISTRECORD_H
#define _REJISTRY_VALUELISTRECORD_H

#include <cstdint>
#include <memory>
#include <string>

// Local includes
#include "Record.h"
#include "VKRecord.h"

namespace Rejistry {

    /**
     */
    class ValueListRecord : public Record {
    public:
        typedef std::unique_ptr<ValueListRecord> ValueListRecordPtr;

        ValueListRecord(RegistryByteBuffer * buf, uint32_t offset, uint32_t numValues);
        
        virtual ~ValueListRecord() {}
    
        /**
         * Get the value records, in list order. An entry that is not a
         * usable VK record, or whose name can't be read, is skipped and the
         * entries after it are still read. Only entries inside the list's own
         * cell are read; if the cell's size is unusable, the list is read as
         * it always was, and the first unusable entry throws.
         * @returns The list of value records.
         * @throws RegistryParseException if the list has entries but none
         * is usable.
         */
        VKRecord::VKRecordUniqPtrList getValues() const;

        /**
         * Fetch the value with the given name from the value list.
         * Values are read in list order and the first match is returned;
         * the values after it are not read. An unusable entry is skipped.
         * @param name The name of the value to fetch.
         * @returns The matching value record.
         * @throws NoSuchElementException if no value matches and every entry
         * could be read.
         * @throws RegistryParseException if no value matches and an entry
         * could not be used (value lists keep no name hashes, so it may be
         * the value), or the count claims more entries than the list's cell
         * holds.
         */
        VKRecord::VKRecordUniqPtr getValue(const std::wstring& name) const;

        /**
        * @returns The ValueListRecord size
        */
        size_t getValuesSize() const { return _numValues; }

    private:
        static const uint16_t VALUE_LIST_OFFSET = 0x00;

        uint32_t _numValues = 0;

        /**
         * Where the value record that the entry at index names starts in the
         * buffer.
         */
        uint32_t getRecordOffset(uint32_t index) const;

        VKRecord::VKRecordUniqPtr getValueAt(uint32_t index) const;

        /**
         * The entry at index as a value record whose name can be read.
         * @throws RegistryParseException saying why the entry can't be used.
         */
        VKRecord::VKRecordUniqPtr getUsableValueAt(uint32_t index) const;

        /**
         * Does the entry at index name a cell that holds a VK record?
         * Checked without an exception, so a list of damaged entries costs
         * no more to read than a sound one.
         */
        bool entryIsVK(uint32_t index) const;

        /**
         * How many entries to read: the value count, but no more entries
         * than lie inside the list's cell.
         * @param canSkip Set to true if the cell's size is usable, so an
         * unusable entry can be skipped.
         * @param pastCell Set to true if the count claims entries past the
         * cell, which are not read.
         */
        uint32_t getReadableLength(bool& canSkip, bool& pastCell) const;

    protected:
        ValueListRecord() {};
        ValueListRecord(const ValueListRecord &) = delete;
        ValueListRecord& operator=(const ValueListRecord &) = delete;

    };
};

#endif
