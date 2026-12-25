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
 * \file Record.h
 *
 */
#ifndef _REJISTRY_RECORD_H
#define _REJISTRY_RECORD_H

#include <string>

// Local includes
#include "BinaryBlock.h"

namespace Rejistry {

    /**
     * Common base class for structures that are found within Cells.
     */
    class Record : public BinaryBlock {
    public:
        Record(RegistryByteBuffer * buf, uint32_t offset) : BinaryBlock(*buf, offset) { }
        
        virtual ~Record() {}
    
        /**
         * Get the magic bytes that determine the Record's type.
         * @returns A 2 character string that is the magic record header.
         * @throws RegistryParseException.
         */
        virtual std::string getMagic() const;

    private:
        static const uint8_t MAGIC_OFFSET = 0x0;

    protected:
        Record() {};
        Record(const Record &) {};
        Record& operator=(const Record &) = delete;

        /**
         * For a list record, which is the data of one cell: how many entries
         * of entrySize bytes, the first one firstEntry bytes into the record,
         * lie inside that cell and inside the buffer. Entries past the cell
         * are not part of the list.
         * @param count Set to the number of entries that fit, if the cell's
         * size field is usable.
         * @returns false if the cell's size field is not usable, so the
         * number of entries is unknown.
         */
        bool entriesInCell(uint32_t firstEntry, uint32_t entrySize, uint32_t& count) const;

        /**
         * Do two key or value names match, the way Windows compares them:
         * over their whole length, NULs included, ignoring case? Case is
         * folded as _wcsicmp folds it, one NUL-free run at a time, so two
         * names without a NUL compare exactly as _wcsicmp compares them.
         */
        static bool namesMatch(const std::wstring& a, const std::wstring& b);

        /**
         * Is the name stored in the hive certain not to match the given
         * name? Compares it where it lies, so a lookup needn't build a
         * record and a string for every name it passes.
         * @param offset Where the stored name starts in buf.
         * @param length Its length in bytes.
         * @param ascii Is it stored one byte per character, not as UTF-16?
         * @returns true only if namesMatch() would not match the two names.
         * false decides nothing: the names may match, or may need
         * namesMatch() to tell them apart, or the stored name can't be read.
         */
        static bool storedNameDiffers(const RegistryByteBuffer& buf, uint32_t offset, uint32_t length, bool ascii,
            const std::wstring& name);
    };

};

#endif
