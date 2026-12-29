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
 * \file RegistryValue.cpp
 *
 */

// Local includes
#include "RegistryValue.h"

namespace Rejistry {
    RegistryValue::RegistryValue(const RegistryValue& rv) {
        _vk = std::make_unique<VKRecord>(*(rv._vk));
    }

    RegistryValue::~RegistryValue() {
    }

    std::wstring RegistryValue::getName() const {
        return _vk->getName();
    }

    bool RegistryValue::hasName() const {
        return _vk->hasName();
    }

    ValueData::VALUE_TYPES RegistryValue::getValueType() const {
        return _vk->getValueType();
    }

    uint32_t RegistryValue::getRawValueType() const {
        return _vk->getRawValueType();
    }

    ValueData::ValueDataUniqPtr RegistryValue::getValue() const {
        return _vk->getValue();
    }

    uint32_t RegistryValue::getValueLength() const {
        return _vk->getDataLength();
    }
};
