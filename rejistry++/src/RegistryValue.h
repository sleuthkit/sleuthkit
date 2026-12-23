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
 * \file RegistryValue.h
 *
 */
#ifndef _REJISTRY_REGISTRYVALUE_H
#define _REJISTRY_REGISTRYVALUE_H

#include <string>
#include <vector>

// Local includes
#include "ValueData.h"
#include "VKRecord.h"

namespace Rejistry {

    /**
     * Class that represents a Registry value.
     */
    class RegistryValue {
    public:

        typedef std::unique_ptr<RegistryValue> RegistryValueUniqPtr;
        typedef std::vector<RegistryValueUniqPtr> RegistryValuePtrList;

        RegistryValue(std::unique_ptr<VKRecord> vk) { _vk = std::move(vk); }
        RegistryValue(const RegistryValue& );

        virtual ~RegistryValue();
        
        /**
         * Get the name of this value.
         * @returns The value's name; "" for the key's default value, which
         * has no name (regedit shows it as VKRecord::DEFAULT_VALUE_NAME).
         */
        std::wstring getName() const;

        /**
         * @returns false for the key's default value, which has no name and
         * is looked up by "" (RegistryKey::getValue); true otherwise,
         * including for a value literally named "(Default)".
         */
        bool hasName() const;

        /**
         * Get the type of this value.
         * @returns Enum type of value: the low 16 bits of the stored type
         * only; see getRawValueType().
         */
        ValueData::VALUE_TYPES getValueType() const;

        /**
         * @returns The full 32-bit type as stored; see
         * VKRecord::getRawValueType().
         */
        uint32_t getRawValueType() const;

        /**
         * Get the value data: the bytes actually stored for the value, found
         * by its stored size and inline flag, not by its type (see
         * VKRecord::getValue()). Numbers are decoded from those bytes, so a
         * REG_DWORD stored in a cell is read from the cell, and a short number
         * is zero-extended (see ValueData::getAsNumber()). A value of an
         * unknown type (e.g. a DEVPROP type) returns its stored bytes, or no
         * data if they cannot be read.
         *
         * The size of the returned data can differ from getValueLength() in
         * either direction; see getValueLength().
         *
         * @returns Unique pointer to the value data.
         * @throws RegistryParseException on error, including running out of
         * memory; no other exception. This includes a REG_DWORD or
         * REG_DWORD_BIG_ENDIAN stored in a cell that cannot be read, and a
         * data offset that wraps past 4 GB.
         */
        ValueData::ValueDataUniqPtr getValue() const;

        /**
         * Get the length of the value in bytes, as declared by the value's
         * record in the hive.
         *
         * Do not use this to size reads of the value data. The data getValue()
         * returns can be shorter: a corrupt or crafted hive can declare more
         * than is stored (a cell or db record that holds less, or an inline
         * value declared longer than its 4-byte field), and getValue()
         * returns only the bytes present. It can also be longer: an inline
         * REG_DWORD or REG_DWORD_BIG_ENDIAN always returns its whole 4-byte
         * field, even when declared 0-3 bytes long. Use the size of the
         * returned data (e.g. getAsRawData().size()) instead.
         *
         * @returns The declared length of the value in bytes.
         */
        uint32_t getValueLength() const;

    private:
        RegistryValue();
        RegistryValue& operator=(const RegistryValue &);

        std::unique_ptr<VKRecord> _vk;
    };
};

#endif
