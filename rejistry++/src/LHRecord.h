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
 * \file LHRecord.h
 *
 */
#ifndef _REJISTRY_LHRECORD_H
#define _REJISTRY_LHRECORD_H

#include <cstdint>
#include <string>

// Local includes
#include "DirectSubkeyListRecord.h"

namespace Rejistry {

    /**
     */
    class LHRecord : public DirectSubkeyListRecord {
    public:
        static const std::string MAGIC;

        LHRecord(RegistryByteBuffer * buf, uint32_t offset);
        
        virtual ~LHRecord() {}

    protected:
        /**
         * An lh entry keeps a hash of its key's name, so an entry whose hash
         * differs from the hash of name is not that key. Only names made of
         * ASCII characters are checked: Windows upper-cases other characters
         * with its own table. A name with a NUL in it is not checked either,
         * because lookups compare names only up to their first NUL.
         */
        virtual bool entryMayBeNamed(uint16_t index, const std::wstring& name) const override;

    private:
        LHRecord() {};
        LHRecord(const LHRecord &);
        LHRecord& operator=(const LHRecord &);
    };
};

#endif
