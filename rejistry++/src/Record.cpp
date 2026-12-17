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
 * \file Record.cpp
 *
 */

#include <cstdlib>
#include <cwchar>

// Local includes
#include "Record.h"

namespace Rejistry {

    std::string Record::getMagic() const {
        return getASCIIString(MAGIC_OFFSET, 0x2);
    }

    // Windows compares counted names, so a NUL is a character like any
    // other. _wcsnicmp stops at a NUL, so each run between NULs is compared
    // on its own; a NUL can only match a NUL.
    bool Record::namesMatch(const std::wstring& a, const std::wstring& b) {
        if (a.size() != b.size()) {
            return false;
        }
        size_t start = 0;
        while (true) {
            size_t nulA = a.find(L'\0', start);
            size_t nulB = b.find(L'\0', start);
            if (nulA != nulB) {
                return false;
            }
            size_t end = (nulA == std::wstring::npos) ? a.size() : nulA;
            if (end > start && _wcsnicmp(a.c_str() + start, b.c_str() + start, end - start) != 0) {
                return false;
            }
            if (nulA == std::wstring::npos) {
                return true;
            }
            start = nulA + 1;
        }
    }

    // The cell's size field is the 4 bytes before its data; negative means
    // allocated. The size includes the field itself.
    bool Record::entriesInCell(uint32_t firstEntry, uint32_t entrySize, uint32_t& count) const {
        static const uint32_t CELL_SIZE_FIELD = 0x4;
        if (_offset < CELL_SIZE_FIELD || entrySize == 0) {
            return false;
        }
        const uint32_t cellOffset = _offset - CELL_SIZE_FIELD;
        if (!_buf->hasData(cellOffset, CELL_SIZE_FIELD)) {
            return false;
        }
        int32_t raw = (int32_t)_buf->getDWord(cellOffset);
        if (raw == 0 || raw == (int32_t)0x80000000) {
            return false;
        }
        uint32_t cellSize = (uint32_t)std::abs(raw);
        if (cellSize < CELL_SIZE_FIELD + firstEntry) {
            return false;
        }
        // A size that runs past the end of the buffer is damaged; only the
        // entries that are in the buffer can be read.
        uint32_t inBuffer = _buf->size() - cellOffset;
        if (cellSize > inBuffer) {
            cellSize = inBuffer;
            if (cellSize < CELL_SIZE_FIELD + firstEntry) {
                count = 0;
                return true;
            }
        }
        count = (cellSize - CELL_SIZE_FIELD - firstEntry) / entrySize;
        return true;
    }

};
