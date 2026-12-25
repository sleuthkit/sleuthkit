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
 * \file RIRecord.h
 *
 */
#ifndef _REJISTRY_RIRECORD_H
#define _REJISTRY_RIRECORD_H

#include <cstdint>
#include <string>

// Local includes
#include "SubkeyListRecord.h"
#include "NKRecord.h"

namespace Rejistry {

    /**
     */
    class RIRecord : public SubkeyListRecord {
    public:
        static const std::string MAGIC;

        RIRecord(RegistryByteBuffer * buf, uint32_t offset);
        
        virtual ~RIRecord() {}

        /**
         * Get the subkeys of every sub-list, in order. A sub-list that can't
         * be read, or none of whose entries can be used, is skipped and the
         * other sub-lists are still read. So is a sub-list that is an ri list
         * already being read, which would lead back into itself, or one
         * that is nested more than MAX_NESTING deep. The read stops when it has
         * used more bytes than the hive has (see ListWalk) and keeps what it
         * read. Only entries inside the list's own cell are read; if the
         * cell's size is unusable, the list is read as it always was.
         * @throws RegistryParseException if the list has entries but none
         * gives a usable subkey.
         */
        virtual std::vector<std::unique_ptr<NKRecord>> getSubkeys() const;

        virtual std::unique_ptr<NKRecord> findSubkey(const std::wstring& name) const override;

        virtual std::unique_ptr<NKRecord> findSubkeyInLookup(const std::wstring& name, ListWalk& walk) const override;

    private:
        static const uint16_t LIST_START_OFFSET = 0x04;
        static const uint16_t LIST_ENTRY_SIZE = 0x04;

        // Windows writes ri lists of lf, lh or li lists, never of ri lists.
        static const size_t MAX_NESTING = 32;

        RIRecord();
        RIRecord(const RIRecord &);
        RIRecord& operator=(const RIRecord &);

        /**
         * How many sub-list entries to read: the list length, but no more
         * entries than lie inside the list's cell.
         * @param canSkip Set to true if the cell's size is usable, so an
         * unusable sub-list can be skipped.
         * @param pastCell Set to true if the list claims entries past its
         * cell, which are not read.
         */
        uint16_t getReadableLength(bool& canSkip, bool& pastCell) const;

        /**
         * The sub-list at index, told the cell of the key that owns this
         * list: its entries are that key's subkeys too.
         */
        SubkeyListRecordPtr getSubkeyListAt(uint16_t index) const;

        uint32_t getSubkeyListCellOffset(uint16_t index) const;

        /**
         * Marks an ri list as being read for as long as this object lives.
         * @throws RegistryParseException if MAX_NESTING lists are already
         * being read.
         */
        class ListOnPath {
        public:
            ListOnPath(ListWalk& walk, uint32_t listOffset);
            ~ListOnPath() { _path.pop_back(); }
            ListOnPath(const ListOnPath&) = delete;
            ListOnPath& operator=(const ListOnPath&) = delete;
        private:
            std::vector<uint32_t>& _path;
        };

        /**
         * getSubkeys(), as one step of a read that may have come through
         * other ri lists.
         */
        std::vector<std::unique_ptr<NKRecord>> getSubkeysInWalk(ListWalk& walk) const;

        /**
         * The subkeys of one sub-list of this list.
         * @throws RegistryParseException if the sub-list is an ri list
         * already being read or nested too deeply, or if walk has no room
         * left for it.
         */
        std::vector<std::unique_ptr<NKRecord>> getSubkeysOfList(const SubkeyListRecord& list, ListWalk& walk) const;
    };
};

#endif
