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
 * \file ValueData.cpp
 *
 */

#include <algorithm>

// Local includes
#include "ValueData.h"
#include "RejistryException.h"

namespace Rejistry {

    namespace {
        /**
         * Decodes the first width bytes (4 or 8) of the data as a number.
         * Bytes the data lacks count as 0: a short value keeps the bytes it
         * has, as the low-order bytes of a little-endian number or the
         * high-order bytes of a big-endian one.
         */
        uint64_t decodeNumber(const RegistryByteBuffer& buf, const uint32_t width, const bool bigEndian) {
            const uint32_t n = std::min(buf.size(), width);
            const ByteBuffer::ByteArray bytes = n ? buf.getData(0, n) : ByteBuffer::ByteArray();
            uint64_t result = 0;
            for (uint32_t i = 0; i < width; i++) {
                const uint64_t b = i < n ? bytes[i] : 0;
                if (bigEndian) {
                    result = (result << 8) | b;
                }
                else {
                    result |= b << (8 * i);
                }
            }
            return result;
        }
    }

    std::wstring ValueData::getAsString() const {
        switch(_type) {
        case ValueData::VALTYPE_SZ:
        case ValueData::VALTYPE_EXPAND_SZ:
        case ValueData::VALTYPE_LINK:
            return _buf->getUTF16String();
        default:
            throw IllegalArgumentException("Cannot get string data for non string type.");
        }
    }

    std::vector<std::wstring> ValueData::getAsStringList() const {
        std::vector<std::wstring> stringList;
        switch(_type) {
        case ValueData::VALTYPE_SZ:
        case ValueData::VALTYPE_EXPAND_SZ:
        case ValueData::VALTYPE_LINK:
            stringList.push_back(_buf->getUTF16String());
            break;
        case ValueData::VALTYPE_MULTI_SZ:
            stringList = _buf->getStringList();
            break;
        default:
            throw IllegalArgumentException("Cannot get string data for non string type.");
        }

        return stringList;
    }

    ByteBuffer::ByteArray ValueData::getAsRawData() const {
        return _buf->getData();
    }

    uint64_t ValueData::getAsNumber() const {
        switch(_type) {
        case ValueData::VALTYPE_DWORD:
            return decodeNumber(*_buf, 4, false);
        case ValueData::VALTYPE_QWORD:
            return decodeNumber(*_buf, 8, false);
        case ValueData::VALTYPE_FILETIME:
            // Fewer than 8 bytes is not a time. Return 0, "no time", rather
            // than a bogus date made of a fragment.
            if (_buf->size() < 8) {
                return 0;
            }
            return decodeNumber(*_buf, 8, false);
        case ValueData::VALTYPE_BIG_ENDIAN:
            if (_rawType == static_cast<uint32_t>(ValueData::VALTYPE_BIG_ENDIAN)) {
                // A genuine REG_DWORD_BIG_ENDIAN (type exactly 5).
                return decodeNumber(*_buf, 4, true);
            }
            // Another type whose low 16 bits are 5, e.g. DEVPROP_TYPE_UINT16
            // (0xFFFF0005): little-endian.
            return decodeNumber(*_buf, 4, false);
        default:
            throw IllegalArgumentException("Cannot get string data for non string type.");
        }
    }

    std::wstring ValueData::getValueType(ValueData::VALUE_TYPES type) {
        switch (type) {
        case ValueData::VALTYPE_SZ:
            return L"REG_SZ";
        case ValueData::VALTYPE_EXPAND_SZ:
            return L"REG_EXPAND_SZ";
        case ValueData::VALTYPE_MULTI_SZ:
            return L"REG_MULTI_SZ";
        case ValueData::VALTYPE_BIG_ENDIAN:
            return L"REG_BIG_ENDIAN";
        case ValueData::VALTYPE_BIN:
            return L"REG_BIN";
        case ValueData::VALTYPE_DWORD:
            return L"REG_DWORD";
        case ValueData::VALTYPE_QWORD:
            return L"REG_QWORD";
        case ValueData::VALTYPE_LINK:
            return L"REG_LINK";
        case ValueData::VALTYPE_NONE:
            return L"REG_NONE";
        case ValueData::VALTYPE_RESOURCE_LIST:
            return L"REG_RESOURCE_LIST";
        case ValueData::VALTYPE_FULL_RESOURCE_DESCRIPTOR:
            return L"REG_FULL_RESOURCE_DESCRIPTOR";
        case ValueData::VALTYPE_RESOURCE_REQUIREMENTS_LIST:
            return L"REG_RESOURCE_REQUIREMENTS_LIST";
        case ValueData::VALTYPE_FILETIME:
            return L"REG_FILETIME";
        default:
            return L"Unrecognized type";
        }
    }
};
