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
 * \file ValueData.h
 *
 */
#ifndef _REJISTRY_VALUEDATA_H
#define _REJISTRY_VALUEDATA_H

#include <string>
#include <list>
#include <cstdint>

// Local includes
#include "RegistryByteBuffer.h"

namespace Rejistry {

    /**
     * Class that represents the actual data associated
     * with a registry value.
     */
    class ValueData {
    public:
        typedef std::unique_ptr<ValueData> ValueDataUniqPtr;

        enum VALUE_TYPES {
            VALTYPE_NONE = 0,
            VALTYPE_SZ,
            VALTYPE_EXPAND_SZ,
            VALTYPE_BIN,
            VALTYPE_DWORD,
            VALTYPE_BIG_ENDIAN,
            VALTYPE_LINK,
            VALTYPE_MULTI_SZ,
            VALTYPE_RESOURCE_LIST,
            VALTYPE_FULL_RESOURCE_DESCRIPTOR,
            VALTYPE_RESOURCE_REQUIREMENTS_LIST,
            VALTYPE_QWORD,
            //https://binaryforay.blogspot.com/2015/01/registry-hive-basics-part-3-vk-records.html
            VALTYPE_FILETIME = 0x10,     
        };

        /// Map the value type enum to a string.
        static std::wstring getValueType(ValueData::VALUE_TYPES type);

        /**
         * @param type The low 16 bits of the stored type (see
         * VKRecord::getValueType()).
         * @param rawType The full 32-bit type as stored (see
         * VKRecord::getRawValueType()).
         */
        ValueData(std::unique_ptr<RegistryByteBuffer> buf, const VALUE_TYPES type, const uint32_t rawType) {
            _buf = std::move(buf);
            _type = type;
            _rawType = rawType;
        }

        ~ValueData() {
        }

        /**
         * @returns The low 16 bits of the value's type; see
         * getRawValueType().
         */
        VALUE_TYPES getValueType() const { return _type; };

        /**
         * @returns The full 32-bit type as stored. It differs from
         * getValueType() when the high word is set, e.g. a DEVPROP_TYPE_*
         * (0xFFFF00xx) value under Enum\...\Properties.
         */
        uint32_t getRawValueType() const { return _rawType; }

        /**
         * Get the data as a string if the underlying registry data type
         * is compatible: REG_SZ, REG_EXPAND_SZ and REG_LINK, decoded as
         * UTF-16LE. Like every getAs*() decoder, this goes by the low 16
         * bits of the stored type (getValueType()). A DEVPROP_TYPE_INT32
         * value (raw type 0xFFFF0006) therefore decodes as text; use
         * getRawValueType() to tell it apart from a REG_LINK.
         * @returns Data as UTF16 little endian string.
         * @throws 
         */
        std::wstring getAsString() const;

        /**
         * Get the data as a list of strings if the underlying registry 
         * data type is compatible. Data that can be parsed as a string
         * (see getAsString()) is returned in a list with one entry
         * @returns Data as a list of UTF16 little endian strings.
         * @throws 
         */
        std::vector<std::wstring> getAsStringList() const;

        /**
         * Get the raw binary data from this value.
         * The size of the returned data is the authoritative length. It can
         * differ from RegistryValue::getValueLength() in either direction:
         * smaller when the hive stores less than declared, larger for an
         * inline REG_DWORD/REG_DWORD_BIG_ENDIAN declared 0-3 bytes long
         * (always the whole 4-byte field). Size any reads by it, not by the
         * declared length.
         * @returns A copy of the data bytes.
         */
        ByteBuffer::ByteArray getAsRawData() const;

        /**
         * Get the data from this value as a number if the underlying
         * registry type is compatible.
         * A REG_DWORD_BIG_ENDIAN is decoded big-endian only when its raw
         * type is exactly 5 (getRawValueType()); another type whose low 16
         * bits are 5, e.g. DEVPROP_TYPE_UINT16 (0xFFFF0005), is decoded
         * little-endian.
         * A value shorter than its type's width (4 bytes for REG_DWORD and
         * REG_DWORD_BIG_ENDIAN, 8 for REG_QWORD) keeps the bytes it has,
         * zero-extended: as the low-order bytes of a little-endian number,
         * the high-order bytes of a big-endian one. A REG_FILETIME shorter
         * than 8 bytes gives 0 ("no time"). Bytes past the width are
         * ignored. Compare getAsRawData().size() with the width to detect a
         * short value.
         * @returns Numeric representation of the value.
         * @throws
         */
        uint64_t getAsNumber() const;

    private:
        ValueData();
        ValueData(const ValueData &);
        ValueData& operator=(const ValueData &);

        std::unique_ptr<RegistryByteBuffer> _buf;
        VALUE_TYPES _type;
        uint32_t _rawType;
    };
};

#endif
