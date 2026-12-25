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
 * \file RIRecord.cpp
 *
 */
#include <algorithm>
#include <exception>
#include <memory>

// Local includes
#include "RIRecord.h"
#include "RejistryException.h"
#include "REGFHeader.h"

namespace Rejistry {
    const std::string RIRecord::MAGIC = "ri";

    RIRecord::RIRecord(RegistryByteBuffer * buf, uint32_t offset) : SubkeyListRecord(buf, offset) {
        if (!(getMagic() == MAGIC)) {
            throw RegistryParseException("RIRecord magic value not found.");
        }
    }

    uint16_t RIRecord::getReadableLength(bool& canSkip, bool& pastCell) const {
        uint16_t listLength = getListLength();
        uint32_t inCell = 0;
        canSkip = entriesInCell(LIST_START_OFFSET, LIST_ENTRY_SIZE, inCell);
        pastCell = canSkip && listLength > inCell;
        return pastCell ? (uint16_t)inCell : listLength;
    }

    SubkeyListRecord::SubkeyListRecordPtr RIRecord::getSubkeyListAt(uint16_t index) const {
        auto c = std::make_unique< Cell >(_buf, getSubkeyListCellOffset(index));
        SubkeyListRecord::SubkeyListRecordPtr list = c->getSubkeyList();
        list->setOwnerCell(_ownerCell);
        return list;
    }

    uint32_t RIRecord::getSubkeyListCellOffset(uint16_t index) const {
        uint32_t offset = getDWord(LIST_START_OFFSET + (index * LIST_ENTRY_SIZE));
        return REGFHeader::FIRST_HBIN_OFFSET + offset;
    }

    NKRecord::NKRecordUniqPtr RIRecord::findSubkey(const std::wstring& name) const {
        ListWalk walk(_buf->size());
        return findSubkeyInLookup(name, walk);
    }

    RIRecord::ListOnPath::ListOnPath(ListWalk& walk, uint32_t listOffset) : _path(walk.riPath) {
        if (_path.size() >= MAX_NESTING) {
            throw RegistryParseException("Subkey index lists are nested too deeply.");
        }
        _path.push_back(listOffset);
    }

    // Search the sub-lists in order, reading each only until a match. The
    // reads have no side effects, so a sub-list this lookup already searched
    // (or is still searching further up, when an ri list leads back into
    // itself) cannot give a different answer and is skipped. That keeps one
    // lookup to one pass over each distinct sub-list, and stops a
    // self-referencing ri list from recursing until the stack overflows.
    // A sub-list that can't be read, or that holds an unusable entry which
    // may be the key, doesn't end the search: the key may be in a later
    // sub-list. If none has it, that sub-list's error is thrown.
    NKRecord::NKRecordUniqPtr RIRecord::findSubkeyInLookup(const std::wstring& name, ListWalk& walk) const {
        ListOnPath onPath(walk, _offset);
        bool canSkip = false;
        bool pastCell = false;
        std::exception_ptr mayBeIt;
        uint16_t length = getReadableLength(canSkip, pastCell);
        for (uint16_t index = 0; index < length && !walk.exhausted; ++index) {
            try {
                uint32_t cellOffset = getSubkeyListCellOffset(index);
                if (!walk.searchedLists.insert(cellOffset).second) {
                    continue;
                }
                SubkeyListRecord::SubkeyListRecordPtr list = getSubkeyListAt(index);
                if (!walk.use(list->getEntryBytes())) {
                    throw RegistryParseException("Subkey index list leads to more entries than the hive can hold.");
                }
                NKRecord::NKRecordUniqPtr nk = list->findSubkeyInLookup(name, walk);
                if (nk) {
                    return nk;
                }
            }
            catch (RegistryParseException&) {
                if (!canSkip) {
                    throw;
                }
                if (!mayBeIt) {
                    mayBeIt = std::current_exception();
                }
            }
        }

        if (mayBeIt) {
            std::rethrow_exception(mayBeIt);
        }
        if (pastCell) {
            throw RegistryParseException("Subkey index list claims more entries than its cell holds.");
        }
        return nullptr;
    }

    NKRecord::NKRecordUniqPtrList RIRecord::getSubkeys() const {
        ListWalk walk(_buf->size());
        return getSubkeysInWalk(walk);
    }

    // An ri list whose sub-list is an ri list still being read further up
    // would read itself again, without end, until the stack overflows: an ri
    // list that lists itself, or two that list each other. That sub-list is
    // unusable. A sub-list listed twice without such a loop is still read
    // twice.
    NKRecord::NKRecordUniqPtrList RIRecord::getSubkeysOfList(const SubkeyListRecord& list, ListWalk& walk) const {
        const RIRecord* ri = dynamic_cast<const RIRecord*>(&list);
        if (ri != nullptr && std::find(walk.riPath.begin(), walk.riPath.end(), ri->_offset) != walk.riPath.end()) {
            throw RegistryParseException("Subkey index list leads back into itself.");
        }
        if (!walk.use(list.getEntryBytes())) {
            throw RegistryParseException("Subkey index list leads to more entries than the hive can hold.");
        }
        if (ri != nullptr) {
            return ri->getSubkeysInWalk(walk);
        }

        // The smallest cell that holds a key record: the cell's 4-byte size
        // and the record's 0x4C bytes before the name.
        static const uint64_t MIN_NK_CELL_SIZE = 0x50;
        NKRecord::NKRecordUniqPtrList subkeys = list.getSubkeys();
        walk.use(subkeys.size() * MIN_NK_CELL_SIZE);
        return subkeys;
    }

    NKRecord::NKRecordUniqPtrList RIRecord::getSubkeysInWalk(ListWalk& walk) const {
        ListOnPath onPath(walk, _offset);
        NKRecord::NKRecordUniqPtrList finalNKRecordList;
        bool canSkip = false;
        bool pastCell = false;
        std::exception_ptr firstError;
        uint16_t length = getReadableLength(canSkip, pastCell);

        if (!canSkip) {
            SubkeyListRecord::SubkeyListRecordPtrList subkeyLists;
            for (uint16_t index = 0; index < length; ++index) {
                subkeyLists.push_back(getSubkeyListAt(index));
            }
            for (const auto& subkeyList : subkeyLists) {
                for (auto& nk : getSubkeysOfList(*subkeyList, walk)) {
                    finalNKRecordList.push_back(std::move(nk));
                }
            }
            return finalNKRecordList;
        }

        for (uint16_t index = 0; index < length && !walk.exhausted; ++index) {
            try {
                for (auto& nk : getSubkeysOfList(*getSubkeyListAt(index), walk)) {
                    finalNKRecordList.push_back(std::move(nk));
                }
            }
            catch (RegistryParseException&) {
                if (!firstError) {
                    firstError = std::current_exception();
                }
            }
        }

        // A list none of whose sub-lists gives a usable subkey is unreadable,
        // not empty.
        if (finalNKRecordList.empty()) {
            if (firstError) {
                std::rethrow_exception(firstError);
            }
            if (pastCell) {
                throw RegistryParseException("Subkey index list claims more entries than its cell holds.");
            }
        }
        return finalNKRecordList;
    }
};
