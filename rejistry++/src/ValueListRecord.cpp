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
 * \file ValueListRecord.cpp
 *
 */
#include <algorithm>
#include <cstring>
#include <memory>

// Local includes
#include "ValueListRecord.h"
#include "REGFHeader.h"
#include "RejistryException.h"

namespace Rejistry {
    ValueListRecord::ValueListRecord(RegistryByteBuffer * buf, uint32_t offset, uint32_t numValues) 
        : Record(buf, offset), _numValues(numValues) {}

    // An entry that is not a usable VK record is skipped and the entries
    // after it are still read (see DirectSubkeyListRecord::getSubkeys for
    // where such entries come from).
    VKRecord::VKRecordUniqPtrList ValueListRecord::getValues() const {
        VKRecord::VKRecordUniqPtrList valueList;
        bool canSkip = false;
        bool pastCell = false;
        int64_t firstUnusable = -1;
        uint32_t length = getReadableLength(canSkip, pastCell);

        for (uint32_t index = 0; index < length; ++index) {
            if (!canSkip) {
                valueList.push_back(getValueAt(index));
                continue;
            }
            if (entryIsVK(index)) {
                try {
                    valueList.push_back(getUsableValueAt(index));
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
        if (valueList.empty()) {
            if (firstUnusable >= 0) {
                getUsableValueAt((uint32_t)firstUnusable);
                throw RegistryParseException("Value list entry cannot be used.");
            }
            if (pastCell) {
                throw RegistryParseException("Value list claims more entries than its cell holds.");
            }
        }
        return valueList;
    }

    VKRecord::VKRecordUniqPtr ValueListRecord::getValue(const std::wstring& name) const {
        bool canSkip = false;
        bool pastCell = false;
        int64_t firstUnusable = -1;     // value lists keep no name hashes: any unusable entry may be the value
        uint32_t length = getReadableLength(canSkip, pastCell);

        for (uint32_t index = 0; index < length; ++index) {
            if (canSkip && !entryIsVK(index)) {
                if (firstUnusable < 0) {
                    firstUnusable = index;
                }
                continue;
            }
            if (canSkip && VKRecord::isNotNamed(*_buf, getRecordOffset(index), name)) {
                continue;
            }
            try {
                VKRecord::VKRecordUniqPtr valueRecord = getValueAt(index);
                // An empty name asks for the default value, the one with no name.
                if (name.empty() ? !valueRecord->hasName()
                                 : namesMatch(name, valueRecord->getName())) {
                    return valueRecord;
                }
            }
            catch (RegistryParseException&) {
                if (!canSkip) {
                    throw;
                }
                if (firstUnusable < 0) {
                    firstUnusable = index;
                }
            }
        }

        // No match. If an entry could not be used, or the count claims entries
        // past the list's cell, the value is not known to be missing.
        if (firstUnusable >= 0) {
            getUsableValueAt((uint32_t)firstUnusable);
            throw RegistryParseException("Value list entry cannot be used.");
        }
        if (pastCell) {
            throw RegistryParseException("Value list claims more entries than its cell holds.");
        }
        throw NoSuchElementException("Failed to find value.");
    }

    uint32_t ValueListRecord::getRecordOffset(uint32_t index) const {
        uint32_t cellOffset = REGFHeader::FIRST_HBIN_OFFSET + getDWord(VALUE_LIST_OFFSET + (0x4 * index));
        return cellOffset + 0x4;
    }

    VKRecord::VKRecordUniqPtr ValueListRecord::getValueAt(uint32_t index) const {
        uint32_t offset = getDWord(VALUE_LIST_OFFSET + (0x4 * index));
        offset += REGFHeader::FIRST_HBIN_OFFSET;

        auto c = std::make_unique< Cell >(_buf, offset);
        return c->getVKRecord();
    }

    VKRecord::VKRecordUniqPtr ValueListRecord::getUsableValueAt(uint32_t index) const {
        VKRecord::VKRecordUniqPtr valueRecord = getValueAt(index);
        if (!valueRecord->hasReadableName()) {
            valueRecord->getName();     // throws the reason the name can't be read
        }
        return valueRecord;
    }

    bool ValueListRecord::entryIsVK(uint32_t index) const {
        uint32_t relativeOffset = VALUE_LIST_OFFSET + (0x4 * index);
        if (!_buf->hasData(_offset + relativeOffset, 4)) {
            return false;
        }
        return _buf->hasSignature(getRecordOffset(index), "vk");
    }

    // Only entries inside the list's own cell are read, which also bounds a
    // damaged value count. When the cell's size is unusable, the list is read
    // as it always was.
    uint32_t ValueListRecord::getReadableLength(bool& canSkip, bool& pastCell) const {
        canSkip = false;
        pastCell = false;
        if (_numValues == 0) {
            return 0;       // A key without values has a list at offset 0, with no cell.
        }
        uint32_t inCell = 0;
        canSkip = entriesInCell(VALUE_LIST_OFFSET, 0x4, inCell);
        pastCell = canSkip && _numValues > inCell;
        return pastCell ? inCell : _numValues;
    }
};
