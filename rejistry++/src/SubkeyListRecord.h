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
 * \file SubkeyListRecord.h
 *
 */
#ifndef _REJISTRY_SUBKEYLISTRECORD_H
#define _REJISTRY_SUBKEYLISTRECORD_H

#include <cstdint>
#include <memory>
#include <string>
#include <list>
#include <set>

// Local includes
#include "Record.h"

namespace Rejistry {

    class NKRecord;

    /**
     * Subkey lists are simple lists of pointers/hash tuples. Different types
     * of subkey lists have been used in different versions of Windows.
     */
    class SubkeyListRecord : public Record {
    public:
        typedef std::unique_ptr<SubkeyListRecord> SubkeyListRecordPtr;
        typedef std::vector<SubkeyListRecordPtr> SubkeyListRecordPtrList;

        SubkeyListRecord(RegistryByteBuffer * buf, uint32_t offset) : Record(buf, offset) {}
        
        virtual ~SubkeyListRecord() {}
    
        /**
         * @returns The number of subkeys this list has.
         */
        virtual uint16_t getListLength() const;

        /**
         * @returns The list of subkeys.
         */
        virtual std::vector<std::unique_ptr<NKRecord>> getSubkeys() const = 0;

        /**
         * Fetch the subkey with the given name from the subkey list.
         * Entries are read in list order and the first one whose name
         * matches (case-insensitively) is returned; the entries after it
         * are not read. An entry that can't be used is skipped.
         * @param name The name of the subkey to fetch.
         * @returns The matching subkey record.
         * @throws NoSuchElementException if no entry matches and none of the
         * skipped entries can be the key.
         * @throws RegistryParseException if no entry matches and a skipped
         * entry may be the key, or the list claims more entries than its
         * cell holds.
         */
        std::unique_ptr<NKRecord> getSubkey(const std::wstring& name) const;

        /**
         * Like getSubkey(), but returns nullptr when no entry matches. Lists
         * override it to read one entry at a time; the default goes through
         * getSubkeys().
         */
        virtual std::unique_ptr<NKRecord> findSubkey(const std::wstring& name) const;

        /**
         * findSubkey() as one step of a lookup that may pass through nested
         * ri lists. searchedLists holds the cells of the sub-lists the lookup
         * has already entered; only RIRecord uses it.
         */
        virtual std::unique_ptr<NKRecord> findSubkeyInLookup(const std::wstring& name, std::set<uint32_t>& searchedLists) const;

        /**
         * Tell the list how many subkeys the key that owns it says it has. A
         * list whose own length claims more entries than its cell holds then
         * reads no more entries than that count, so leftover entries in the
         * cell's unused room don't add keys. Unknown (0xFFFFFFFF) by default.
         */
        void setOwnerSubkeyCount(uint32_t count) { _ownerCount = count; }

        /**
         * Tell the list the cell offset of the key that owns it, as the key
         * records of its subkeys hold it in their parent field. An entry
         * whose key record names another parent is then not used: in a hive
         * whose transaction logs were not applied, a list can name a cell
         * that holds another key's record. An ri list passes the owner on to
         * its sub-lists. Unknown by default, and then no parent is checked.
         */
        void setOwnerCell(uint32_t cellOffset) { _ownerCell = cellOffset; }

    private:
        static const uint16_t LIST_LENGTH_OFFSET = 0x02;

    protected:
        /**
         * The name comparison getSubkey() uses.
         */
        static bool nameMatches(const NKRecord& nk, const std::wstring& name);

        /**
         * The owning key's subkey count, as setOwnerSubkeyCount() gave it.
         */
        uint32_t _ownerCount = 0xFFFFFFFF;

        static const uint32_t UNKNOWN_CELL = 0xFFFFFFFF;

        /**
         * The owning key's cell offset, as setOwnerCell() gave it.
         */
        uint32_t _ownerCell = UNKNOWN_CELL;

        SubkeyListRecord();
        SubkeyListRecord(const SubkeyListRecord &) = delete;
        SubkeyListRecord& operator=(const SubkeyListRecord &) = delete;
    };
};

#endif
