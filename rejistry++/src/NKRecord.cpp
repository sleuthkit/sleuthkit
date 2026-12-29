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
 * \file NKRecord.cpp
 *
 */
#include <memory>

// Local includes
#include "NKRecord.h"
#include "REGFHeader.h"
#include "RejistryException.h"
#include "DirectSubkeyListRecord.h"
#include "EmptySubkeyList.h"

namespace Rejistry {

    const std::string NKRecord::MAGIC = "nk";

    NKRecord::NKRecord(RegistryByteBuffer * buf, uint32_t offset) : Record(buf, offset) {
        if (!(getMagic() == MAGIC)) {
            throw RegistryParseException("NKRecord magic value not found.");
        }
    }

    NKRecord::NKRecord(const NKRecord& sourceRecord) : Record(sourceRecord._buf, sourceRecord._offset) {        
    }

    bool NKRecord::hasClassname() const {
        return getDWord(CLASSNAME_OFFSET_OFFSET) != 0xFFFFFFFFL;
    }

    std::wstring NKRecord::getClassName() const {
        if (!hasClassname()) {
            return L"";
        }

        int32_t offset = (int32_t)getDWord(CLASSNAME_OFFSET_OFFSET);
        if (offset < 0) {
            throw RegistryParseException("Invalid class name offset.");
        }
        uint32_t classnameOffset = REGFHeader::FIRST_HBIN_OFFSET + (uint32_t)offset;
        auto c = std::make_unique< Cell >(_buf, classnameOffset);
        std::vector<uint8_t> data = c->getData();

        uint16_t length = getWord(CLASSNAME_LENGTH_OFFSET);
        if (length > data.size()) {
            throw RegistryParseException("Cell size insufficient for parsing classname.");
        }

        // Class names are stored as UTF-16LE. Cast directly to wchar_t rather
        // than widening each byte individually via the iterator constructor.
        return std::wstring(reinterpret_cast<const wchar_t*>(data.data()), length / sizeof(wchar_t));
    }

    uint64_t NKRecord::getTimestamp() const {
        return getQWord(TIMESTAMP_OFFSET);
    }

    bool NKRecord::isRootKey() const {
        return (getWord(FLAGS_OFFSET) == 0x2C);
    }

    bool NKRecord::hasAsciiName() const {
        return (getWord(FLAGS_OFFSET) & 0x0020) == 0x0020;
    }

    std::wstring NKRecord::getName() const {
        uint32_t nameLength = getWord(NAME_LENGTH_OFFSET);
        uint32_t numOfChars = hasAsciiName() ? nameLength : (nameLength / 2); // CT-2984

        if (numOfChars > MAX_NAME_LENGTH) {
            throw RegistryParseException("Key name exceeds maximum length.");
        }

        if (hasAsciiName()) {
            std::vector<uint8_t> name = getData(NAME_OFFSET, nameLength);
            return std::wstring(name.begin(), name.end());
        }

        return getUTF16String(NAME_OFFSET, nameLength);
    }

    bool NKRecord::hasReadableName() const {
        uint32_t nameLength = getWord(NAME_LENGTH_OFFSET);
        bool ascii = hasAsciiName();
        uint32_t numOfChars = ascii ? nameLength : (nameLength / 2);
        if (numOfChars > MAX_NAME_LENGTH) {
            return false;
        }
        // getUTF16String returns "" for a zero length without reading anything.
        return (!ascii && nameLength == 0) || _buf->hasData(_offset + NAME_OFFSET, nameLength);
    }

    bool NKRecord::isNotNamed(const RegistryByteBuffer& buf, uint32_t recordOffset, const std::wstring& name) {
        uint32_t nameLength = buf.getWord(recordOffset + NAME_LENGTH_OFFSET);
        bool ascii = (buf.getWord(recordOffset + FLAGS_OFFSET) & 0x0020) == 0x0020;
        if ((ascii ? nameLength : nameLength / 2) > MAX_NAME_LENGTH) {
            return false;       // getName throws
        }
        return storedNameDiffers(buf, recordOffset + NAME_OFFSET, nameLength, ascii, name);
    }

    bool NKRecord::hasParentRecord() const {
        if (isRootKey()) {
            return false;
        }

        try {
            std::unique_ptr< NKRecord > nkRecord(getParentRecord());
            return true;
        }
        catch (RegistryParseException& ) {
            return false;
        }
    }

    std::unique_ptr<NKRecord> NKRecord::getParentRecord() const {
        int32_t offset = (int32_t)getDWord(PARENT_RECORD_OFFSET_OFFSET);
        if (offset < 0) {
            throw RegistryParseException("Invalid parent record offset.");
        }
        uint32_t parentOffset = REGFHeader::FIRST_HBIN_OFFSET + (uint32_t)offset;
        auto c = std::make_unique< Cell >(_buf, parentOffset);
        return c->getNKRecord();
    }

    uint32_t NKRecord::getNumberOfValues() const {
        uint32_t num = getDWord(VALUES_NUMBER_OFFSET);
        if (num == 0xFFFFFFFF) {
            return 0;
        }
        return num;
    }

    uint32_t NKRecord::getSubkeyCount() const {
        uint32_t num = getDWord(SUBKEY_NUMBER_OFFSET);
        if (num == 0xFFFFFFFF) {
            return 0;
        }
        return num;
    }

    SubkeyListRecord::SubkeyListRecordPtr NKRecord::getSubkeyList() const {
        if (getSubkeyCount() == 0) {
            return std::make_unique<EmptySubkeyList>(_buf, 0);
        }

        uint32_t offset = (uint32_t)getDWord(SUBKEY_LIST_OFFSET_OFFSET);
        offset += REGFHeader::FIRST_HBIN_OFFSET;

        auto c = std::make_unique< Cell >(_buf, offset);

        SubkeyListRecord::SubkeyListRecordPtr list = c->getSubkeyList();
        list->setOwnerSubkeyCount(getSubkeyCount());
        // The record is the data of its cell, after the cell's 4-byte size.
        list->setOwnerCell(_offset - 0x4 - REGFHeader::FIRST_HBIN_OFFSET);
        return list;
    }

    ValueListRecord::ValueListRecordPtr NKRecord::getValueList() const {
        if (getNumberOfValues() == 0) {
            return std::make_unique<ValueListRecord>(_buf, 0, 0);
        }

        uint32_t offset = (uint32_t)getDWord(VALUE_LIST_OFFSET_OFFSET);
        offset += REGFHeader::FIRST_HBIN_OFFSET;

        auto c = std::make_unique< Cell >(_buf, offset);
        return c->getValueListRecord(getNumberOfValues());
    }
};
