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
 * \file DirectSubkeyListRecord.cpp
 *
 */
#include <memory>
// Local includes
#include "DirectSubkeyListRecord.h"
#include "REGFHeader.h"
#include "RejistryException.h"

namespace Rejistry {
    
    // Unusable entries come from damaged lists, and from hives whose
    // transaction logs were not applied: a list already written to the hive
    // file can name a key cell that only the logs hold, or a cell that holds
    // another key's record.
    NKRecord::NKRecordUniqPtrList DirectSubkeyListRecord::getSubkeys() const {
        NKRecord::NKRecordUniqPtrList subkeyList;
        bool canSkip = false;
        bool pastCell = false;
        int32_t firstUnusable = -1;
        uint16_t length = getReadableLength(canSkip, pastCell);

        for (uint16_t index = 0; index < length; ++index) {
            if (!canSkip) {
                subkeyList.push_back(getSubkeyAt(index));
                continue;
            }
            if (entryIsSubkey(index)) {
                try {
                    subkeyList.push_back(getUsableSubkeyAt(index));
                    continue;
                }
                catch (RegistryParseException&) {
                }
            }
            if (firstUnusable < 0) {
                firstUnusable = index;
            }
        }

        // A list none of whose entries can be used is unreadable, not empty.
        if (subkeyList.empty()) {
            if (firstUnusable >= 0) {
                throwUnusable((uint16_t)firstUnusable);
            }
            if (pastCell) {
                throw RegistryParseException("Subkey list claims more entries than its cell holds.");
            }
        }
        return subkeyList;
    }

    NKRecord::NKRecordUniqPtr DirectSubkeyListRecord::findSubkey(const std::wstring& name) const {
        bool canSkip = false;
        bool pastCell = false;
        int32_t mayBeIt = -1;       // the first unusable entry that may be the key asked for
        uint16_t length = getReadableLength(canSkip, pastCell);

        for (uint16_t index = 0; index < length; ++index) {
            if (!canSkip) {
                NKRecord::NKRecordUniqPtr nk = getSubkeyAt(index);
                if (nameMatches(*nk, name)) {
                    return nk;
                }
                continue;
            }
            if (entryIsSubkey(index)) {
                if (NKRecord::isNotNamed(*_buf, getRecordOffset(index), name)) {
                    continue;
                }
                try {
                    NKRecord::NKRecordUniqPtr nk = getSubkeyAt(index);
                    if (nameMatches(*nk, name)) {
                        return nk;
                    }
                    continue;
                }
                catch (RegistryParseException&) {
                }
            }
            if (mayBeIt < 0 && entryMayBeNamed(index, name)) {
                mayBeIt = index;
            }
        }

        // No match. If an unusable entry may be the key, or the list claims
        // entries past its cell, the key is not known to be missing.
        if (mayBeIt >= 0) {
            throwUnusable((uint16_t)mayBeIt);
        }
        if (pastCell) {
            throw RegistryParseException("Subkey list claims more entries than its cell holds.");
        }
        return nullptr;
    }

    uint32_t DirectSubkeyListRecord::getRecordOffset(uint16_t index) const {
        uint32_t cellOffset = REGFHeader::FIRST_HBIN_OFFSET + getDWord(LIST_START_OFFSET + (index * _itemSize));
        return cellOffset + 0x4;
    }

    NKRecord::NKRecordUniqPtr DirectSubkeyListRecord::getSubkeyAt(uint16_t index) const {
        uint32_t relativeOffset = LIST_START_OFFSET + (index * _itemSize);
        uint32_t offset = getDWord(relativeOffset);
        uint32_t parentOffset = REGFHeader::FIRST_HBIN_OFFSET + offset;
        auto c = std::make_unique< Cell >(_buf, parentOffset);
        return c->getNKRecord();
    }

    NKRecord::NKRecordUniqPtr DirectSubkeyListRecord::getUsableSubkeyAt(uint16_t index) const {
        NKRecord::NKRecordUniqPtr nk = getSubkeyAt(index);
        if (!nk->hasReadableName()) {
            nk->getName();      // throws the reason the name can't be read
        }
        return nk;
    }

    void DirectSubkeyListRecord::throwUnusable(uint16_t index) const {
        getUsableSubkeyAt(index);       // throws if the entry names no key record, or its name can't be read
        if (!entryIsSubkey(index)) {
            throw RegistryParseException("Subkey list entry names a key with another parent.");
        }
        throw RegistryParseException("Subkey list entry cannot be used.");
    }

    bool DirectSubkeyListRecord::entryIsSubkey(uint16_t index) const {
        uint32_t relativeOffset = LIST_START_OFFSET + (index * _itemSize);
        if (!_buf->hasData(_offset + relativeOffset, 4)) {
            return false;
        }
        uint32_t recordOffset = getRecordOffset(index);
        if (!_buf->hasSignature(recordOffset, "nk")) {
            return false;
        }
        return _ownerCell == UNKNOWN_CELL
            || (_buf->hasData(recordOffset, NK_PARENT_OFFSET + 0x4)
                && _buf->getDWord(recordOffset + NK_PARENT_OFFSET) == _ownerCell);
    }

    // A list whose length doesn't fit in its cell is damaged, and the cell's
    // unused room can hold leftover entries; the owning key's subkey count,
    // when known, is then the better bound.
    uint16_t DirectSubkeyListRecord::getReadableLength(bool& canSkip, bool& pastCell) const {
        uint16_t listLength = getListLength();
        uint32_t inCell = 0;
        canSkip = entriesInCell(LIST_START_OFFSET, _itemSize, inCell);
        pastCell = canSkip && listLength > inCell;
        if (!pastCell) {
            return listLength;
        }
        return (uint16_t)(_ownerCount < inCell ? _ownerCount : inCell);
    }

    bool DirectSubkeyListRecord::entryMayBeNamed(uint16_t, const std::wstring&) const {
        return true;
    }

    uint32_t DirectSubkeyListRecord::getEntryHint(uint16_t index) const {
        return getDWord(LIST_START_OFFSET + (index * _itemSize) + 0x4);
    }

};
