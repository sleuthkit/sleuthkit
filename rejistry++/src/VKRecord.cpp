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
 * \file VKRecord.cpp
 *
 */
#include <cstdint>
#include <memory>
#include <new>
#include <algorithm>

// Local includes
#include "VKRecord.h"
#include "RejistryException.h"
#include "REGFHeader.h"

namespace Rejistry {

    namespace {
        // Size of a cell holding a "db" (big data) record: the 12-byte record from
        // the REGF spec (signature, segment count, segment list offset, padding)
        // plus the cell's 4-byte size field.
        const uint32_t DB_RECORD_CELL_SIZE = 16;

        // Smallest cell that holds a db record without its 4 padding bytes: the
        // cell size field, the signature, the segment count and the segment
        // list offset.
        const uint32_t DB_RECORD_MIN_CELL_SIZE = 12;

        // Offset of the hive's minor format version in the base block.
        // REGFHeader::MINOR_VERSION_OFFSET is private.
        const uint32_t HIVE_MINOR_VERSION_OFFSET = 0x18;

        // First hive format minor version that has db records.
        const uint32_t DB_RECORD_MIN_MINOR_VERSION = 4;

        // Offset of a db record's segment count from the start of its cell:
        // the cell size field (4) plus the "db" signature (2).
        const uint32_t DB_CELL_SEGMENT_COUNT_OFFSET = 0x06;

        /**
         * True if the cell holding a value's data is a "db" (big data) record.
         * The cell must have the "db" signature and the value's declared length
         * must be larger than the cell. In addition, either:
         * - the cell is exactly DB_RECORD_CELL_SIZE bytes (any format version), or
         * - the hive is format 1.4 or later, the cell is at least
         *   DB_RECORD_MIN_CELL_SIZE bytes, and the record's segment count is
         *   exactly the number of DB_DATA_SIZE segments the declared length
         *   needs.
         *
         * Hive format 1.3 and earlier have no db records: a value larger than
         * DB_DATA_SIZE is stored whole in a single cell, and its data can happen to
         * start with the bytes 'd' 'b'. Checking the cell size as well keeps such
         * values from being misread as db records. Only a corrupt 1.3 value whose
         * cell is exactly DB_RECORD_CELL_SIZE bytes and starts with "db" is still
         * taken for a db record; following its bogus segment list is
         * bounds-checked and normally throws RegistryParseException.
         *
         * In format 1.4 and later a db record can sit in a cell larger than
         * DB_RECORD_CELL_SIZE. The segment count check means a data cell that
         * merely starts with "db" is still read as data.
         *
         * @param buf The buffer holding the whole hive, starting at the base block.
         * @param cell The cell the value's data offset points to.
         * @param cellOffset The cell's absolute offset in buf.
         * @param declaredLength The value's declared data length (flag clear).
         */
        bool isDBRecordCell(const RegistryByteBuffer& buf, const Cell& cell, uint32_t cellOffset, uint32_t declaredLength) {
            try {
                if (cell.getDataSignature() != "db") {
                    return false;
                }
                uint32_t cellSize = cell.getLength();
                if (cellSize == DB_RECORD_CELL_SIZE) {
                    return declaredLength > cellSize;
                }
                if (buf.getDWord(HIVE_MINOR_VERSION_OFFSET) < DB_RECORD_MIN_MINOR_VERSION) {
                    return false;
                }
                if (cellSize < DB_RECORD_MIN_CELL_SIZE || cellSize >= declaredLength) {
                    return false;
                }
                if (!buf.hasData(cellOffset, DB_RECORD_MIN_CELL_SIZE)) {
                    return false;
                }
                const uint64_t segmentSize = DBIndirectRecord::DB_DATA_SIZE;
                uint64_t expectedSegments = ((uint64_t)declaredLength + segmentSize - 1) / segmentSize;
                return buf.getWord(cellOffset + DB_CELL_SEGMENT_COUNT_OFFSET) == expectedSegments;
            }
            catch (RegistryParseException& ) {
                // Unreadable signature or cell length: not a usable db record.
                return false;
            }
        }
    }

    const std::string VKRecord::MAGIC = "vk";
    const std::wstring VKRecord::DEFAULT_VALUE_NAME = L"(Default)";

    VKRecord::VKRecord(RegistryByteBuffer * buf, uint32_t offset) : Record(buf, offset) {
        if (!(getMagic() == MAGIC)) {
            throw RegistryParseException("VKRecord magic value not found.");
        }
    }

    VKRecord::VKRecord(const VKRecord& sourceRecord) : Record(sourceRecord._buf, sourceRecord._offset) {        
    }

    bool VKRecord::hasName() const {
        return (getWord(NAME_LENGTH_OFFSET) != 0x0);
    }

    bool VKRecord::hasAsciiName() const {
        return (getWord(NAME_FLAGS_OFFSET) & 0x1) == 0x1;
    }

    std::wstring VKRecord::getName() const {
        if (! hasName()) {
            return VKRecord::DEFAULT_VALUE_NAME;
        }

        uint32_t nameLength = getWord(NAME_LENGTH_OFFSET);
        uint32_t numOfChars = hasAsciiName() ? nameLength : (nameLength / 2); // CT-2984

        if (numOfChars > MAX_NAME_LENGTH) {
            throw RegistryParseException("Value name length exceeds maximum length.");
        }

        if (hasAsciiName()) {
            // TODO: This is a little hacky but it should work fine
            // for ASCII strings.
            std::vector<uint8_t> name = getData(NAME_OFFSET_OFFSET, nameLength);
            return std::wstring(name.begin(), name.end());
        }

        return getUTF16String(NAME_OFFSET_OFFSET, nameLength);
    }

    bool VKRecord::hasReadableName() const {
        if (!hasName()) {
            return true;
        }
        uint32_t nameLength = getWord(NAME_LENGTH_OFFSET);
        uint32_t numOfChars = hasAsciiName() ? nameLength : (nameLength / 2);
        if (numOfChars > MAX_NAME_LENGTH) {
            return false;
        }
        return _buf->hasData(_offset + NAME_OFFSET_OFFSET, nameLength);
    }

    bool VKRecord::isNotNamed(const RegistryByteBuffer& buf, uint32_t recordOffset, const std::wstring& name) {
        uint32_t nameLength = buf.getWord(recordOffset + NAME_LENGTH_OFFSET);
        bool ascii = (buf.getWord(recordOffset + NAME_FLAGS_OFFSET) & 0x1) == 0x1;
        if ((ascii ? nameLength : nameLength / 2) > MAX_NAME_LENGTH) {
            return false;       // getName throws
        }
        // A length of zero, the default value, is never ruled out.
        return storedNameDiffers(buf, recordOffset + NAME_OFFSET_OFFSET, nameLength, ascii, name);
    }

    ValueData::VALUE_TYPES VKRecord::getValueType() const {
        return (ValueData::VALUE_TYPES)(getDWord(VALUE_TYPE_OFFSET) & 0x0000FFFF);
    }

    uint32_t VKRecord::getRawValueType() const {
        return getDWord(VALUE_TYPE_OFFSET);
    }

    uint32_t VKRecord::getDataLength() const {
        // Clear the DATA_STORED_INLINE flag, if set; the rest is the length.
        return getDWord(DATA_LENGTH_OFFSET) & ~DATA_STORED_INLINE;
    }

    uint32_t VKRecord::getRawDataLength() const {
        return getDWord(DATA_LENGTH_OFFSET);
    }

    bool VKRecord::isDataInline() const {
        return (getRawDataLength() & DATA_STORED_INLINE) != 0;
    }

    uint32_t VKRecord::getDataOffset() const {
        if (isDataInline()) {
            // The data is in the record's own data offset field.
            return _offset + DATA_OFFSET_OFFSET;
        }
        // Wraps for fields >= 0xFFFFF000; see the header.
        return REGFHeader::FIRST_HBIN_OFFSET + getDWord(DATA_OFFSET_OFFSET);
    }

    ByteBuffer::ByteArray VKRecord::readDataBytes(uint32_t inlineMinimum) const {
        const uint32_t length = getDataLength();

        if (isDataInline()) {
            // The data is in the 4-byte data offset field, however long the
            // declared length is.
            const uint32_t fieldSize = INLINE_DATA_SIZE;
            const uint32_t n = std::min(std::max(length, inlineMinimum), fieldSize);
            return getData(DATA_OFFSET_OFFSET, n);
        }

        if (length == 0) {
            // No data. Windows leaves such values (tombstones) with the data
            // offset field set to 0xFFFFFFFF, so the field is not read.
            return ByteBuffer::ByteArray();
        }

        // 0x1000 + the field must not wrap: 0xFFFFFFFF ("no cell") and any
        // field above 0xFFFFEFFF would name an offset in the base block.
        const uint32_t relativeOffset = getDWord(DATA_OFFSET_OFFSET);
        if (relativeOffset > UINT32_MAX - REGFHeader::FIRST_HBIN_OFFSET) {
            throw RegistryParseException("Cell offset is out of range.");
        }
        const uint32_t cellOffset = REGFHeader::FIRST_HBIN_OFFSET + relativeOffset;
        Cell c(_buf, cellOffset);

        if (length > DB_DATA_SIZE && isDBRecordCell(*_buf, c, cellOffset, length)) {
            // Larger values are stored either as a "db" record pointing to a
            // list of data segments (format 1.4 and later) or whole in a single
            // cell (1.3 and earlier); see isDBRecordCell().
            ByteBuffer::ByteArray bytes = c.getDBRecord()->getData(length);
            if (bytes.size() > length) {
                bytes.resize(length);
            }
            return bytes;
        }

        // A malformed hive can declare a length larger than the cell that
        // holds the data: return only the bytes present, never more than the
        // declared length.
        return c.getDataPrefix(length);
    }

    ValueData::ValueDataUniqPtr VKRecord::getValue() const {
        const ValueData::VALUE_TYPES type = getValueType();

        try {
            ByteBuffer::ByteArray bytes;

            switch (type) {
            case ValueData::VALTYPE_BIN:
            case ValueData::VALTYPE_NONE:
            case ValueData::VALTYPE_SZ:
            case ValueData::VALTYPE_EXPAND_SZ:
            case ValueData::VALTYPE_MULTI_SZ:
            case ValueData::VALTYPE_LINK:
            case ValueData::VALTYPE_RESOURCE_LIST:
            case ValueData::VALTYPE_FULL_RESOURCE_DESCRIPTOR:
            case ValueData::VALTYPE_RESOURCE_REQUIREMENTS_LIST:
            case ValueData::VALTYPE_QWORD:
            case ValueData::VALTYPE_FILETIME:
                bytes = readDataBytes(0);
                break;
            case ValueData::VALTYPE_DWORD:
            case ValueData::VALTYPE_BIG_ENDIAN:
                // An inline DWORD always fills the 4-byte field.
                bytes = readDataBytes(INLINE_DATA_SIZE);
                break;
            default:
                // A type outside the known ones, e.g. a DEVPROP type
                // (0xFFFF0012, ...) that Windows PnP writes under
                // Enum\...\Properties. Its bytes are returned, or no data if
                // they can't be read.
                try {
                    bytes = readDataBytes(0);
                }
                catch (RegistryParseException&) {
                    bytes.clear();
                }
                break;
            }

            const uint32_t size = static_cast<uint32_t>(bytes.size());
            return std::make_unique<ValueData>(std::make_unique<RegistryByteBuffer>(std::make_unique<ByteBuffer>(bytes, size)), type, getRawValueType());
        }
        catch (std::bad_alloc&) {
            // Callers catch only RegistryParseException.
            throw RegistryParseException("Cannot allocate memory for value data.");
        }
    }
};
