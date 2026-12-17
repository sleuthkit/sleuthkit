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
 * \file LHRecord.cpp
 *
 */

// Local includes
#include "LHRecord.h"
#include "RejistryException.h"

namespace Rejistry {
    const std::string LHRecord::MAGIC = "lh";

    LHRecord::LHRecord(RegistryByteBuffer * buf, uint32_t offset) : DirectSubkeyListRecord(buf, offset, 0x8) {
        if (!(getMagic() == MAGIC)) {
            throw RegistryParseException("LHRecord magic value not found.");
        }
    }

    // Windows' hash: for each UTF-16 unit of the upper-cased name,
    // hash = hash * 37 + unit, modulo 2^32. Windows hashes a NUL like any
    // other unit, and a lookup compares whole names (Record::namesMatch),
    // so the hash of the whole name, NULs included, is the one to check.
    bool LHRecord::entryMayBeNamed(uint16_t index, const std::wstring& name) const {
        uint32_t hash = 0;
        for (wchar_t ch : name) {
            if (ch > 0x7F) {
                return true;
            }
            if (ch >= L'a' && ch <= L'z') {
                ch = ch - L'a' + L'A';
            }
            hash = hash * 37 + static_cast<uint32_t>(ch);
        }
        try {
            return getEntryHint(index) == hash;
        }
        catch (RegistryParseException&) {
            return true;
        }
    }
};
