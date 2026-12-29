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
 * \file DirectSubkeyListRecord.h
 *
 */
#ifndef _REJISTRY_DIRECTSUBKEYLISTRECORD_H
#define _REJISTRY_DIRECTSUBKEYLISTRECORD_H

#include <cstdint>
#include <string>
#include <list>

// Local includes
#include "SubkeyListRecord.h"

namespace Rejistry {

    /**
     *
     */
    class DirectSubkeyListRecord : public SubkeyListRecord {
    public:
        DirectSubkeyListRecord(RegistryByteBuffer * buf, uint32_t offset, uint32_t itemSize) : SubkeyListRecord(buf, offset) {
            _itemSize = itemSize;
        }
        
        virtual ~DirectSubkeyListRecord() {}

        /**
         * Get the subkeys, in list order. An entry that is not a usable NK
         * record, whose record names another key as its parent, or whose
         * name can't be read, is skipped and the entries after it are still
         * read. Only entries inside the list's own cell are read; if the
         * cell's size is unusable, the list is read as it always was, and
         * the first unusable entry throws.
         * @throws RegistryParseException if the list has entries but none
         * is usable.
         */
        virtual std::vector<std::unique_ptr<NKRecord>> getSubkeys() const;

        /**
         * Find a subkey by name, reading entries in list order as
         * getSubkeys() does. An unusable entry is skipped.
         * @returns nullptr if no entry matches and none of the skipped
         * entries can be the key asked for.
         * @throws RegistryParseException if no entry matches but a skipped
         * entry may be the key, or the list claims more entries than its
         * cell holds.
         */
        virtual std::unique_ptr<NKRecord> findSubkey(const std::wstring& name) const override;

    private:
        static const uint16_t LIST_START_OFFSET = 0x04;

        // Where a key record holds the cell offset of its parent key.
        static const uint32_t NK_PARENT_OFFSET = 0x10;

        uint32_t _itemSize = 0;

        /**
         * Where the record of the key that the entry at index names starts
         * in the buffer.
         */
        uint32_t getRecordOffset(uint16_t index) const;

        std::unique_ptr<NKRecord> getSubkeyAt(uint16_t index) const;

        /**
         * The entry at index as a key record whose name can be read.
         * @throws RegistryParseException saying why the entry can't be used.
         */
        std::unique_ptr<NKRecord> getUsableSubkeyAt(uint16_t index) const;

        /**
         * Throws a RegistryParseException saying why the entry at index,
         * which was skipped, can't be used.
         */
        void throwUnusable(uint16_t index) const;

        /**
         * Does the entry at index name a cell that holds an NK record whose
         * parent field names the key that owns this list, when that key is
         * known? Checked without an exception, so a list of damaged entries
         * costs no more to read than a sound one.
         */
        bool entryIsSubkey(uint16_t index) const;

        /**
         * How many entries to read: the list length, but no more entries
         * than lie inside the list's cell, nor, when the length doesn't fit
         * the cell, than the owning key's subkey count.
         * @param canSkip Set to true if the cell's size is usable, so an
         * unusable entry can be skipped.
         * @param pastCell Set to true if the list claims entries past its
         * cell, which are not read.
         */
        uint16_t getReadableLength(bool& canSkip, bool& pastCell) const;

    protected:
        /**
         * Could the entry at index, which can't be used, be the key with the
         * given name? The default is yes; a list that keeps a hash of each
         * key's name checks it.
         */
        virtual bool entryMayBeNamed(uint16_t index, const std::wstring& name) const;

        /**
         * The second 4 bytes of the 8-byte entry at index: the name hint or
         * hash kept by lf and lh lists.
         */
        uint32_t getEntryHint(uint16_t index) const;

        DirectSubkeyListRecord() {};
        DirectSubkeyListRecord(const DirectSubkeyListRecord &);
        DirectSubkeyListRecord& operator=(const DirectSubkeyListRecord &);
    };
};

#endif
