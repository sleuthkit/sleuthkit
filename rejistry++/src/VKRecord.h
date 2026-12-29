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
 * \file VKRecord.h
 *
 */
#ifndef _REJISTRY_VKRECORD_H
#define _REJISTRY_VKRECORD_H

#include <cstdint>
#include <string>

// Local includes
#include "Record.h"
#include "ValueData.h"

namespace Rejistry {

    /**
     * VK Records contain minimal metadata about a single value and store
     * the offset to a cell which contains the value's data.
     */
    class VKRecord : public Record {
    public:
        /**
         * "(Default)": how regedit and most tools show the default value,
         * whose real name is empty. For display only.
         */
        static const std::wstring DEFAULT_VALUE_NAME;

        typedef std::unique_ptr<VKRecord> VKRecordUniqPtr;
        typedef std::vector< VKRecordUniqPtr > VKRecordUniqPtrList;

        VKRecord(RegistryByteBuffer * buf, uint32_t offset);
        VKRecord(const VKRecord &);
        virtual ~VKRecord() {}
    
        /**
         * Does the record have a name?
         * @returns true if the record has a name, or false for the key's
         * default value, whose name is empty.
         */
        bool hasName() const;

        /**
         * @returns true if name is stored as ASCII, or false for UTF-16LE.
         */
        bool hasAsciiName() const;

        /**
         * Get the name of the value stored by this VKRecord.
         * @returns The name of the value; "" for the key's default value (see
         * DEFAULT_VALUE_NAME for how it is usually shown).
         */
        std::wstring getName() const;

        /**
         * Would getName() succeed? Makes the same checks without building
         * the name.
         * @throws RegistryParseException if the record's own fields can't be
         * read.
         */
        bool hasReadableName() const;

        /**
         * Is the value record at recordOffset in buf certain not to have the
         * given name? Reads only its name (see Record::storedNameDiffers).
         * @returns true only if getName() would succeed and give a name that
         * a lookup doesn't match with this one.
         */
        static bool isNotNamed(const RegistryByteBuffer& buf, uint32_t recordOffset, const std::wstring& name);

        /**
         * Get the type of the value stored by this VKRecord.
         * @returns The type of the value: the low 16 bits only; see
         * getRawValueType().
         * @throws RegistryParseException.
         */
        ValueData::VALUE_TYPES getValueType() const;

        /**
         * @returns The full 32-bit type DWORD as stored. getValueType() keeps
         * only the low 16 bits; values whose high word is set (DEVPROP_TYPE_*
         * 0xFFFF00xx under Enum\...\Properties, SAM RID-typed values above
         * 0xFFFF) differ.
         */
        uint32_t getRawValueType() const;

        /**
         * Do not use this to size reads of the value data: it is the length
         * declared in the record, and the data getValue() returns can be
         * shorter or longer than it (see getValue()). Use the size of the
         * returned data instead.
         * @returns The declared length of the value data.
         */
        uint32_t getDataLength() const;

        /**
         * Get the literal value that describes the value data length.
         * Some interpretation may be required to make this value reasonable.
         * @returns The literal value that describes the value data length.
         */
        uint32_t getRawDataLength() const;

        /**
         * Is the value's data stored inline, in the record's 4-byte data
         * offset field, instead of in a separate cell? Only this flag (bit 31
         * of the raw data length) decides where the data is.
         * @returns true if the data is stored inline.
         */
        bool isDataInline() const;

        /**
         * Informational only; getValue() locates the data itself.
         * @returns For inline data, the absolute offset of the record's data
         * offset field, which holds the data. Otherwise 0x1000 + the data
         * offset field: the absolute offset of the cell it names. That sum
         * wraps for fields >= 0xFFFFF000 (0xFFFFFFFF, the "no cell" value of
         * a Windows tombstone, gives 4095), and getValue() neither reads it
         * for a length of 0 nor follows it when it wraps.
         */
        uint32_t getDataOffset() const;

        /**
         * Parses and returns the data associated with this value.
         *
         * The inline flag and the declared length say where the data is, the
         * same way for every value type:
         * - inline (see isDataInline()): the first min(length, 4) bytes of
         *   the data offset field. A REG_DWORD or REG_DWORD_BIG_ENDIAN value
         *   always gets the whole 4-byte field.
         * - not inline, length 0: no data. The data offset field is not read.
         * - not inline: at most length bytes of the cell the data offset
         *   names, or of the segments of the "db" record it names when length
         *   is over 16344 bytes and the cell is a db record.
         *
         * Size the use of the data by what is returned, never by
         * getDataLength(): the returned data can be shorter (an inline length
         * over 4, or a cell or db record that holds less than declared) or
         * longer (4 bytes for an inline DWORD declared 0-3 bytes long).
         *
         * Numbers are decoded from the returned bytes: a REG_DWORD or
         * REG_DWORD_BIG_ENDIAN stored in a cell is read from that cell, and
         * a number shorter than its type's width is zero-extended (a
         * REG_FILETIME under 8 bytes gives 0; see ValueData::getAsNumber()).
         * A value whose type is not one of the known types returns its stored
         * bytes too, or no data if they cannot be read (no exception unless
         * memory runs out).
         *
         * @returns The data associated with this value. The caller is
         * responsible for freeing the data.
         * @throws RegistryParseException if the data of a known type cannot be
         * read: for example, a data offset that wraps past 4 GB ("Cell offset
         * is out of range."), or a cell or db record that is invalid or
         * extends past the end of the hive. This includes a REG_DWORD or
         * REG_DWORD_BIG_ENDIAN stored in an unreadable cell. Running out of
         * memory is reported as RegistryParseException too; no other
         * exception is thrown.
         */
        ValueData::ValueDataUniqPtr getValue() const;

    private:
        static const std::string MAGIC;
        static const uint8_t NAME_LENGTH_OFFSET = 0x02;
        static const uint8_t DATA_LENGTH_OFFSET = 0x04;
        static const uint8_t DATA_OFFSET_OFFSET = 0x08;
        static const uint8_t VALUE_TYPE_OFFSET = 0x0C;
        static const uint8_t NAME_FLAGS_OFFSET = 0x10;
        static const uint8_t NAME_OFFSET_OFFSET = 0x14;

        // Size of the record's data offset field: the most data an inline
        // value holds.
        static const uint32_t INLINE_DATA_SIZE = 4;
        // Most data one cell holds (16344 bytes). Larger values are stored as a
        // "db" record pointing to data segments in hive format 1.4 and later, or
        // whole in a single cell in 1.3 and earlier.
        static const uint16_t DB_DATA_SIZE = 0x3FD8;
        // Flag in the top bit of the data length field: set when the data (at
        // most 4 bytes) is stored inline, in the record's data offset field,
        // instead of in a separate data cell. The remaining bits are the length.
        static const uint32_t DATA_STORED_INLINE = 0x80000000;

        static const uint16_t MAX_NAME_LENGTH = 16383; //# of characters

        /**
         * Reads the value's stored data bytes, as described for getValue().
         * @param inlineMinimum For inline data, read at least this many bytes
         * of the 4-byte field even when the declared length is smaller (never
         * more than the field). 0 to read the declared length;
         * INLINE_DATA_SIZE for REG_DWORD and REG_DWORD_BIG_ENDIAN.
         * @returns The data bytes; never more than the declared length for
         * data that is not inline.
         * @throws RegistryParseException, or std::bad_alloc, which getValue()
         * converts.
         */
        ByteBuffer::ByteArray readDataBytes(uint32_t inlineMinimum) const;

        VKRecord();
        VKRecord& operator=(const VKRecord &);
    };
};

#endif
