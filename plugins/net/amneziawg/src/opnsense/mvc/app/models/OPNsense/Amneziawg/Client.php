<?php

/*
 * Copyright (C) 2018 Michael Muenz <m.muenz@gmail.com>
 * Copyright (C) 2026 AmneziaWG Contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Amneziawg;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Client extends BaseModel
{
    /**
     * Validate a 32-byte Base64-encoded WireGuard / AmneziaWG key
     */
    private function isValidKey32(string $val): bool
    {
        $decoded = base64_decode(trim($val), true);
        return $decoded !== false && strlen($decoded) === 32;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->clients->client->iterateItems() as $client) {
            if (!$validateFullModel && !$client->isFieldChanged()) {
                continue;
            }
            $ref = $client->__reference;
            foreach (
                [
                    'pubkey' => gettext('Public key must be a valid 32-byte Base64-encoded key.'),
                    'psk' => gettext('Pre-shared key must be a valid 32-byte Base64-encoded key.'),
                    'privkey' => gettext('Private key must be a valid 32-byte Base64-encoded key.'),
                ] as $keyField => $errMsg
            ) {
                $keyVal = trim((string)$client->$keyField);
                if ($keyVal !== '' && !$this->isValidKey32($keyVal)) {
                    $messages->appendMessage(new Message($errMsg, $ref . '.' . $keyField));
                }
            }
            $ka = trim((string)$client->keepalive);
            if ($ka !== '') {
                $parts = explode('-', $ka);
                $valid = false;
                if (count($parts) === 1 && ctype_digit($parts[0])) {
                    $lo = (int)$parts[0];
                    $valid = ($lo >= 1 && $lo <= 65535);
                } elseif (count($parts) === 2 && ctype_digit($parts[0]) && ctype_digit($parts[1])) {
                    $lo = (int)$parts[0];
                    $hi = (int)$parts[1];
                    $valid = ($lo >= 1 && $hi >= $lo && $hi <= 65535);
                }
                if (!$valid) {
                    $messages->appendMessage(
                        new Message(
                            gettext('Persistent keepalive must be between 1 and 65535 or a valid lo-hi range (lo <= hi).'),
                            $ref . '.keepalive'
                        )
                    );
                }
            }
        }

        return $messages;
    }
}
